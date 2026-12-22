#include "rabbit.h"

#include "wire.h"
#include <QCryptographicHash>
#include <QFile>
#include <algorithm>
#include <rabbitmq-c/amqp.h>
#include <rabbitmq-c/framing.h>
#include <rabbitmq-c/ssl_socket.h>
#include <stdexcept>
#include <utility>

namespace benchmark {
namespace {
using namespace std::chrono;
constexpr auto channel = amqp_channel_t(1);
constexpr int bodyLimit = 1024 * 1024;
constexpr QByteArrayView mime("application/x-protobuf");

bool normal(amqp_rpc_reply_t reply) { return reply.reply_type == AMQP_RESPONSE_NORMAL; }

amqp_bytes_t bytes(QByteArrayView value) { return {size_t(value.size()), const_cast<char *>(value.data())}; }

QByteArrayView view(amqp_bytes_t value) {
  return QByteArrayView(static_cast<const char *>(value.bytes), qsizetype(value.len));
}

QByteArray password() {
  QFile file("rabbit-password");
  if (!file.open(QIODevice::ReadOnly) || file.size() != 48)
    throw std::runtime_error("credential");
  return file.readAll();
}

struct Connection {
  amqp_connection_state_t value{};
  int status{};

  ~Connection() { close(); }

  bool close() {
    if (!value)
      return true;
    const auto connection = std::exchange(value, nullptr);
    return amqp_destroy_connection(connection) == AMQP_STATUS_OK;
  }

  bool finish() {
    if (!value)
      return true;
    const timeval wait{0, 500000};
    const bool acknowledged = amqp_set_rpc_timeout(value, &wait) == AMQP_STATUS_OK &&
                              normal(amqp_connection_close(value, AMQP_REPLY_SUCCESS));
    return close() && acknowledged;
  }

  bool open(quint16 port, const QByteArray &pass, Clock::time_point end) {
    value = amqp_new_connection();
    if (!value)
      return false;
    auto *socket = amqp_ssl_socket_new(value);
    if (!socket || amqp_ssl_socket_set_cacert(socket, "ca.pem") != AMQP_STATUS_OK ||
        amqp_ssl_socket_set_key(socket, "cpp.pem", "cpp.key") != AMQP_STATUS_OK ||
        amqp_ssl_socket_set_ssl_versions(socket, AMQP_TLSv1_3, AMQP_TLSv1_3) != AMQP_STATUS_OK)
      return false;
    amqp_ssl_socket_set_verify_peer(socket, 1);
    amqp_ssl_socket_set_verify_hostname(socket, 1);
    auto remaining =
        std::clamp(duration_cast<microseconds>(end - Clock::now()), microseconds(1), microseconds(4000000));
    timeval timeout{long(remaining.count() / 1000000), long(remaining.count() % 1000000)};
    if (amqp_set_handshake_timeout(value, &timeout) != AMQP_STATUS_OK ||
        amqp_set_rpc_timeout(value, &timeout) != AMQP_STATUS_OK)
      return false;
    status = amqp_socket_open_noblock(socket, "localhost", port, &timeout);
    if (status != AMQP_STATUS_OK)
      return false;
    const auto login =
        amqp_login(value, "/kohmar", 2, 131072, 10, AMQP_SASL_METHOD_PLAIN, "bench", pass.constData());
    if (!normal(login)) {
      status =
          login.reply_type == AMQP_RESPONSE_LIBRARY_EXCEPTION ? login.library_error : int(login.reply.id);
      return false;
    }
    return amqp_channel_open(value, channel) != nullptr && normal(amqp_get_rpc_reply(value));
  }

  bool confirm() {
    return amqp_confirm_select(value, channel) != nullptr && normal(amqp_get_rpc_reply(value));
  }
};
} // namespace

bool rabbitAvailable() { return amqp_version_number() == AMQP_VERSION; }

struct Rabbit::State {
  State(quint16 port, std::stop_token stop, QByteArray name)
      : port(port), stop(stop), exchange(std::move(name)), pass(password()) {}

  timeval slice(Clock::time_point end) const {
    const auto delay =
        std::clamp(ceil<microseconds>(end - Clock::now()), microseconds(0), microseconds(50000));
    return {0, long(delay.count())};
  }

  bool active(Clock::time_point end) const { return !stop.stop_requested() && Clock::now() < end; }

  bool connect(Clock::time_point end) {
    if (!producer.open(port, pass, end) || !producer.confirm() || !consumer.open(port, pass, end) ||
        !amqp_basic_qos(consumer.value, channel, 0, 1, 0) || !normal(amqp_get_rpc_reply(consumer.value)) ||
        !amqp_basic_consume(consumer.value, channel, bytes(exchange + ".response"), amqp_empty_bytes, 0, 0, 0,
                            amqp_empty_table) ||
        !normal(amqp_get_rpc_reply(consumer.value)))
      return false;
    sequence = 0;
    ++session;
    return true;
  }

  bool published(Clock::time_point end) {
    while (active(end)) {
      amqp_frame_t frame{};
      auto wait = slice(end);
      const auto status = amqp_simple_wait_frame_noblock(producer.value, &frame, &wait);
      if (status == AMQP_STATUS_TIMEOUT)
        continue;
      if (status != AMQP_STATUS_OK)
        return false;
      if (frame.frame_type == AMQP_FRAME_HEARTBEAT)
        continue;
      if (frame.frame_type != AMQP_FRAME_METHOD || frame.channel != channel ||
          frame.payload.method.id != AMQP_BASIC_ACK_METHOD)
        return false;
      const auto *ack = static_cast<const amqp_basic_ack_t *>(frame.payload.method.decoded);
      const bool accepted =
          ack && (ack->delivery_tag == sequence || (ack->multiple && ack->delivery_tag == 0));
      amqp_maybe_release_buffers(producer.value);
      return accepted;
    }
    return false;
  }

  std::optional<QJsonObject> receive(const QByteArray &id, Clock::time_point end, QJsonObject &trace) {
    while (active(end)) {
      amqp_envelope_t delivery{};
      auto wait = slice(end);
      const auto received = amqp_consume_message(consumer.value, &delivery, &wait, 0);
      if (received.reply_type == AMQP_RESPONSE_LIBRARY_EXCEPTION &&
          received.library_error == AMQP_STATUS_TIMEOUT)
        continue;
      if (!normal(received))
        return {};
      const auto &props = delivery.message.properties;
      constexpr auto flags =
          AMQP_BASIC_CORRELATION_ID_FLAG | AMQP_BASIC_CONTENT_TYPE_FLAG | AMQP_BASIC_DELIVERY_MODE_FLAG;
      const bool usable = (props._flags & flags) == flags && view(props.content_type) == mime &&
                          props.delivery_mode == 2 && view(delivery.exchange) == exchange &&
                          view(delivery.routing_key) == "response" && delivery.message.body.len >= 2 &&
                          delivery.message.body.len <= bodyLimit;
      const bool matched = usable && view(props.correlation_id) == id;
      const auto tag = delivery.delivery_tag;
      if (!matched) {
        amqp_destroy_envelope(&delivery);
        if (!usable || amqp_basic_ack(consumer.value, channel, tag, 0) != AMQP_STATUS_OK)
          return {};
        amqp_maybe_release_buffers(consumer.value);
        continue;
      }
      const auto raw = QByteArray::fromRawData(static_cast<const char *>(delivery.message.body.bytes),
                                               qsizetype(delivery.message.body.len));
      auto decoded = wire::decode(raw);
      trace.insert("response_bytes", QString::number(raw.size()));
      trace.insert("response_sha256",
                   QString::fromLatin1(QCryptographicHash::hash(raw, QCryptographicHash::Sha256).toHex()));
      trace.insert("response_redelivered", bool(delivery.redelivered));
      amqp_destroy_envelope(&delivery);
      if (decoded.isEmpty() || amqp_basic_ack(consumer.value, channel, tag, 0) != AMQP_STATUS_OK)
        return {};
      amqp_maybe_release_buffers(consumer.value);
      trace.insert("response_consumer_ack", true);
      return decoded;
    }
    return {};
  }

  Connection producer, consumer;
  quint16 port;
  std::stop_token stop;
  QByteArray exchange, pass;
  uint64_t sequence{};
  int session{};
};

Rabbit::Rabbit(quint16 port, std::stop_token stop, const QJsonObject &identity)
    : state(std::make_unique<State>(port, stop,
                                    "kohmar." + identity["study_id"].toString().toLatin1() + '.' +
                                        identity["attempt_id"].toString().toLatin1() + '.' +
                                        QByteArray::number(identity["generation"].toInt()))) {}

Rabbit::~Rabbit() = default;

bool Rabbit::closeStream() {
  const bool publisher = state->producer.finish();
  const bool consumer = state->consumer.finish();
  return publisher && consumer;
}

HttpResult Rabbit::post(const QByteArray &body, Clock::time_point end, int snapshot) {
  const auto start = Clock::now();
  const auto until = std::min(start + seconds(5), end);
  auto &s = *state;
  const auto id = QByteArray::number(snapshot);
  QJsonObject trace{{"protocol", "rabbitmq"},
                    {"security", "mtls13_vhost"},
                    {"exchange", QString::fromLatin1(s.exchange)},
                    {"request_route", "request"},
                    {"response_route", "response"},
                    {"request_bytes", QString::number(body.size())}};
  std::optional<QJsonObject> reply;
  if (s.producer.value || s.connect(until)) {
    trace.insert("session", s.session);
    amqp_basic_properties_t props{};
    props._flags =
        AMQP_BASIC_CONTENT_TYPE_FLAG | AMQP_BASIC_DELIVERY_MODE_FLAG | AMQP_BASIC_CORRELATION_ID_FLAG;
    props.content_type = bytes(mime);
    props.delivery_mode = 2;
    props.correlation_id = bytes(id);
    const auto publishing = Clock::now();
    if (amqp_basic_publish(s.producer.value, channel, bytes(s.exchange), amqp_cstring_bytes("request"), 1, 0,
                           &props, bytes(body)) == AMQP_STATUS_OK) {
      trace.insert("published", true);
      ++s.sequence;
      trace.insert("request_publish_ns",
                   QString::number(duration_cast<nanoseconds>(Clock::now() - publishing).count()));
      trace.insert("request_sha256",
                   QString::fromLatin1(QCryptographicHash::hash(body, QCryptographicHash::Sha256).toHex()));
      if (s.published(until)) {
        const auto confirmed = Clock::now();
        trace.insert("request_broker_ack_ns",
                     QString::number(duration_cast<nanoseconds>(confirmed - publishing).count()));
        reply = s.receive(id, until, trace);
      }
    }
  }
  const auto received = Clock::now();
  if (!reply) {
    if (s.producer.status != AMQP_STATUS_OK || s.consumer.status != AMQP_STATUS_OK)
      trace.insert("connect_status",
                   s.producer.status != AMQP_STATUS_OK ? s.producer.status : s.consumer.status);
    s.producer.close();
    s.consumer.close();
    trace.insert("reason", s.stop.stop_requested() ? "cancelled" : "rabbitmq_exchange");
  }
  trace.insert("response_ns", QString::number(duration_cast<nanoseconds>(received - start).count()));
  return {trace, reply, received};
}
} // namespace benchmark
