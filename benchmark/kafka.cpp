#include "kafka.h"

#include "wire.h"
#include <QCryptographicHash>
#include <algorithm>
#include <librdkafka/rdkafka.h>
#include <stdexcept>

namespace benchmark {
namespace {
using namespace std::chrono;
using Config = std::unique_ptr<rd_kafka_conf_t, decltype(&rd_kafka_conf_destroy)>;
using Client = std::unique_ptr<rd_kafka_t, decltype(&rd_kafka_destroy)>;
using PartitionList =
    std::unique_ptr<rd_kafka_topic_partition_list_t, decltype(&rd_kafka_topic_partition_list_destroy)>;
using Message = std::unique_ptr<rd_kafka_message_t, decltype(&rd_kafka_message_destroy)>;
constexpr QByteArrayView key("lab");
constexpr char correlationHeader[] = "snapshot";
constexpr qsizetype bodyLimit = 1024 * 1024;

void option(const Config &config, const char *name, const QByteArray &value) {
  if (rd_kafka_conf_set(config.get(), name, value.constData(), nullptr, 0) != RD_KAFKA_CONF_OK)
    throw std::runtime_error("kafka configuration");
}

Config options(quint16 port) {
  Config config(rd_kafka_conf_new(), rd_kafka_conf_destroy);
  option(config, "bootstrap.servers", "localhost:" + QByteArray::number(port));
  option(config, "broker.address.family", "v4");
  option(config, "security.protocol", "ssl");
  option(config, "ssl.ca.location", "ca.pem");
  option(config, "ssl.certificate.location", "cpp.pem");
  option(config, "ssl.key.location", "cpp.key");
  option(config, "ssl.endpoint.identification.algorithm", "https");
  option(config, "socket.timeout.ms", "4000");
  option(config, "socket.nagle.disable", "true");
  option(config, "message.max.bytes", "1052672");
  option(config, "log_level", "0");
  return config;
}

Client client(rd_kafka_type_t type, Config config) {
  auto *value = rd_kafka_new(type, config.get(), nullptr, 0);
  if (!value)
    throw std::runtime_error("kafka client");
  config.release();
  return {value, rd_kafka_destroy};
}

QString digest(QByteArrayView bytes) {
  return QString::fromLatin1(QCryptographicHash::hash(bytes, QCryptographicHash::Sha256).toHex());
}

QString duration(Clock::time_point start) {
  return QString::number(duration_cast<nanoseconds>(Clock::now() - start).count());
}

QByteArrayView correlation(const rd_kafka_message_t *message) {
  rd_kafka_headers_t *headers = nullptr;
  const void *value = nullptr;
  size_t size = 0;
  if (rd_kafka_message_headers(message, &headers) != RD_KAFKA_RESP_ERR_NO_ERROR ||
      rd_kafka_header_get_last(headers, correlationHeader, &value, &size) != RD_KAFKA_RESP_ERR_NO_ERROR ||
      size > 9)
    return {};
  return {static_cast<const char *>(value), qsizetype(size)};
}
} // namespace

bool kafkaAvailable() { return rd_kafka_version() == RD_KAFKA_VERSION; }

struct Kafka::State {
  State(quint16 port, std::stop_token stop, QByteArray name)
      : stop(stop), request(name + ".request"), response(name + ".response"), producer(publisher(port)),
        consumer(subscriber(port, name + ".cpp")) {
    PartitionList partitions(rd_kafka_topic_partition_list_new(1), rd_kafka_topic_partition_list_destroy);
    rd_kafka_topic_partition_list_add(partitions.get(), response.constData(), 0)->offset =
        RD_KAFKA_OFFSET_STORED;
    if (rd_kafka_assign(consumer.get(), partitions.get()) != RD_KAFKA_RESP_ERR_NO_ERROR)
      throw std::runtime_error("kafka assignment");
    const auto deadline = Clock::now() + seconds(12);
    connect(producer, deadline);
    connect(consumer, deadline);
  }

  void connect(const Client &client, Clock::time_point deadline) const {
    while (active(deadline)) {
      const auto remaining = ceil<milliseconds>(deadline - Clock::now());
      const rd_kafka_metadata_t *data = nullptr;
      const auto timeout = int(std::clamp(remaining, milliseconds(0), milliseconds(500)).count());
      if (rd_kafka_metadata(client.get(), 0, nullptr, &data, timeout) == RD_KAFKA_RESP_ERR_NO_ERROR) {
        const auto connected = data->broker_cnt > 0;
        rd_kafka_metadata_destroy(data);
        if (connected)
          return;
      }
    }
    throw std::runtime_error("kafka bootstrap");
  }

  Client publisher(quint16 port) {
    auto config = options(port);
    option(config, "enable.idempotence", "true");
    option(config, "acks", "all");
    option(config, "max.in.flight.requests.per.connection", "1");
    option(config, "batch.num.messages", "1");
    option(config, "linger.ms", "0");
    option(config, "queue.buffering.max.messages", "8");
    option(config, "message.timeout.ms", "5000");
    rd_kafka_conf_set_opaque(config.get(), this);
    rd_kafka_conf_set_dr_msg_cb(
        config.get(), [](rd_kafka_t *, const rd_kafka_message_t *message, void *owner) {
          auto &self = *static_cast<State *>(owner);
          self.delivery = message->err == RD_KAFKA_RESP_ERR_NO_ERROR && message->partition == 0
                              ? std::optional<int64_t>(message->offset)
                              : std::nullopt;
          self.pending = false;
        });
    return client(RD_KAFKA_PRODUCER, std::move(config));
  }

  static Client subscriber(quint16 port, const QByteArray &group) {
    auto config = options(port);
    option(config, "group.id", group);
    option(config, "enable.auto.commit", "false");
    option(config, "enable.auto.offset.store", "false");
    option(config, "auto.offset.reset", "earliest");
    return client(RD_KAFKA_CONSUMER, std::move(config));
  }

  int wait(Clock::time_point end) const {
    return int(std::clamp(ceil<milliseconds>(end - Clock::now()), milliseconds(0), milliseconds(50)).count());
  }

  bool active(Clock::time_point end) const { return !stop.stop_requested() && Clock::now() < end; }

  std::optional<QJsonObject> receive(const QByteArray &id, Clock::time_point end, QJsonObject &trace) {
    while (active(end)) {
      Message message(rd_kafka_consumer_poll(consumer.get(), wait(end)), rd_kafka_message_destroy);
      if (!message)
        continue;
      if (message->err != RD_KAFKA_RESP_ERR_NO_ERROR || message->partition != 0 || message->offset < 0 ||
          QByteArrayView(static_cast<const char *>(message->key), qsizetype(message->key_len)) != key ||
          message->len < 2 || message->len > size_t(bodyLimit))
        return {};
      auto replyId = correlation(message.get());
      if (replyId.isEmpty())
        return {};
      if (replyId != id) {
        const auto numeric = QByteArray(replyId.data(), replyId.size()).toUInt();
        if (!numeric || numeric > id.toUInt() ||
            rd_kafka_commit_message(consumer.get(), message.get(), 0) != RD_KAFKA_RESP_ERR_NO_ERROR)
          return {};
        continue;
      }
      const auto bytes =
          QByteArray::fromRawData(static_cast<const char *>(message->payload), qsizetype(message->len));
      auto reply = wire::decode(bytes);
      if (reply.isEmpty())
        return {};
      const auto committing = Clock::now();
      if (rd_kafka_commit_message(consumer.get(), message.get(), 0) != RD_KAFKA_RESP_ERR_NO_ERROR)
        return {};
      trace.insert("response_offset", QString::number(message->offset));
      trace.insert("response_commit_ns", duration(committing));
      trace.insert("response_bytes", QString::number(bytes.size()));
      trace.insert("response_sha256", digest(bytes));
      return reply;
    }
    return {};
  }

  std::stop_token stop;
  QByteArray request, response;
  std::optional<int64_t> delivery;
  bool pending{};
  Client producer, consumer;
};

Kafka::Kafka(quint16 port, std::stop_token stop, const QJsonObject &identity)
    : state(std::make_unique<State>(port, stop,
                                    "kohmar." + identity["study_id"].toString().toLatin1() + '.' +
                                        identity["attempt_id"].toString().toLatin1() + '.' +
                                        QByteArray::number(identity["generation"].toInt()))) {}

Kafka::~Kafka() = default;

void Kafka::setStopToken(std::stop_token stop) { state->stop = stop; }

HttpResult Kafka::post(const QByteArray &body, Clock::time_point end, int snapshot, bool bootstrap) {
  auto &s = *state;
  const auto start = Clock::now();
  const auto deadline = std::min(start + seconds(5), end);
  const auto replyDeadline = bootstrap ? std::min(start + seconds(10), end) : deadline;
  const auto id = QByteArray::number(snapshot);
  QJsonObject trace{{"protocol", "kafka"},
                    {"security", "mtls13"},
                    {"key", "lab"},
                    {"partition", 0},
                    {"request_topic", QString::fromLatin1(s.request)},
                    {"response_topic", QString::fromLatin1(s.response)},
                    {"request_bytes", QString::number(body.size())}};
  if (bootstrap)
    trace.insert("bootstrap", true);
  std::optional<QJsonObject> reply;
  while (s.pending && s.active(deadline))
    rd_kafka_poll(s.producer.get(), s.wait(deadline));
  if (s.active(deadline) && !s.pending) {
    s.delivery.reset();
    const auto publishing = Clock::now();
    if (rd_kafka_producev(s.producer.get(), RD_KAFKA_V_TOPIC(s.request.constData()), RD_KAFKA_V_PARTITION(0),
                          RD_KAFKA_V_MSGFLAGS(RD_KAFKA_MSG_F_COPY),
                          RD_KAFKA_V_VALUE(const_cast<char *>(body.constData()), size_t(body.size())),
                          RD_KAFKA_V_KEY(key.data(), size_t(key.size())),
                          RD_KAFKA_V_HEADER(correlationHeader, id.constData(), size_t(id.size())),
                          RD_KAFKA_V_END) == RD_KAFKA_RESP_ERR_NO_ERROR) {
      s.pending = true;
      trace.insert("published", true);
      trace.insert("request_publish_ns", duration(publishing));
      trace.insert("request_sha256", digest(body));
      while (s.pending && s.active(deadline))
        rd_kafka_poll(s.producer.get(), s.wait(deadline));
      if (s.delivery) {
        trace.insert("request_offset", QString::number(*s.delivery));
        trace.insert("request_broker_ack_ns", duration(publishing));
        reply = s.receive(id, replyDeadline, trace);
      }
    }
  }
  if (!reply)
    trace.insert("reason", s.stop.stop_requested() ? "cancelled" : "kafka_exchange");
  trace.insert("response_ns", duration(start));
  return {trace, reply, Clock::now()};
}

bool Kafka::closeStream() {
  const auto producer = rd_kafka_flush(state->producer.get(), 500);
  const auto consumer = rd_kafka_consumer_close(state->consumer.get());
  return producer == RD_KAFKA_RESP_ERR_NO_ERROR && consumer == RD_KAFKA_RESP_ERR_NO_ERROR;
}
} // namespace benchmark
