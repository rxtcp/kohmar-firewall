#include "mqtt.h"

#include "wire.h"
#include <mosquitto.h>
#include <stdexcept>

namespace benchmark {
namespace {
using namespace std::chrono;
constexpr int bodyLimit = 1024 * 1024;

struct Library {
  Library() {
    if (mosquitto_lib_init() != MOSQ_ERR_SUCCESS)
      throw std::runtime_error("mqtt_library");
  }
  ~Library() { mosquitto_lib_cleanup(); }
};
} // namespace

struct Mqtt::State {
  State(quint16 port, std::stop_token stop, QByteArray topic, int qos)
      : port(port), stop(stop), topic(std::move(topic)), qos(qos) {}

  bool waitUntil(Clock::time_point deadline, const auto &ready) {
    while (!ready() && !failed && !stop.stop_requested() && Clock::now() < deadline) {
      auto delay = std::min(milliseconds(50), ceil<milliseconds>(deadline - Clock::now()));
      if (mosquitto_loop(client.get(), int(std::max(delay, milliseconds(0)).count()), 1) != MOSQ_ERR_SUCCESS)
        failed = true;
    }
    return ready() && !failed;
  }

  bool connect(Clock::time_point deadline) {
    failed = subscribed = false;
    client.reset(mosquitto_new(nullptr, true, this));
    if (!client || mosquitto_int_option(client.get(), MOSQ_OPT_PROTOCOL_VERSION, MQTT_PROTOCOL_V311) ||
        mosquitto_tls_set(client.get(), "ca.pem", nullptr, "cpp.pem", "cpp.key", nullptr) ||
        mosquitto_tls_opts_set(client.get(), 1, "tlsv1.2", nullptr))
      return false;
    mosquitto_connect_callback_set(client.get(), [](mosquitto *connection, void *data, int status) {
      auto &self = *static_cast<State *>(data);
      self.failed = status != 0 || mosquitto_subscribe(connection, nullptr,
                                                       (self.topic + "/java/to-cpp/+").constData(), self.qos);
    });
    mosquitto_subscribe_callback_set(client.get(),
                                     [](mosquitto *, void *data, int, int count, const int *granted) {
                                       auto &self = *static_cast<State *>(data);
                                       self.subscribed = count == 1 && granted[0] == self.qos;
                                       self.failed = !self.subscribed;
                                     });
    mosquitto_publish_callback_set(client.get(), [](mosquitto *, void *data, int) {
      static_cast<State *>(data)->published = Clock::now();
    });
    mosquitto_message_callback_set(
        client.get(), [](mosquitto *, void *data, const mosquitto_message *message) {
          auto &self = *static_cast<State *>(data);
          if (message->topic != self.expected || self.reply || message->retain || message->qos != self.qos ||
              message->payloadlen <= 0 || message->payloadlen > bodyLimit)
            return;
          const auto bytes =
              QByteArray::fromRawData(static_cast<const char *>(message->payload), message->payloadlen);
          auto decoded = wire::decode(bytes);
          if (decoded.isEmpty())
            return;
          self.reply = std::move(decoded);
          self.replyBytes = message->payloadlen;
          self.received = Clock::now();
        });
    // The coordinator bounds the lease to 120 seconds, including idle queue drains.
    if (mosquitto_connect(client.get(), "127.0.0.1", port, 120) != MOSQ_ERR_SUCCESS ||
        !waitUntil(deadline, [this] { return subscribed; }))
      return false;
    ++session;
    return true;
  }

  Library library;
  std::unique_ptr<mosquitto, decltype(&mosquitto_destroy)> client{nullptr, &mosquitto_destroy};
  quint16 port;
  std::stop_token stop;
  QByteArray topic;
  int qos;
  int session{};
  bool subscribed{};
  bool failed{};
  QByteArray expected;
  std::optional<QJsonObject> reply;
  std::optional<Clock::time_point> published;
  Clock::time_point received;
  int replyBytes{};
};

Mqtt::Mqtt(quint16 port, std::stop_token stop, const QJsonObject &identity, int qos)
    : state(std::make_unique<State>(port, stop,
                                    "kohmar/" + identity["study_id"].toString().toLatin1() + '/' +
                                        identity["attempt_id"].toString().toLatin1() + '/' +
                                        QByteArray::number(identity["generation"].toInt()),
                                    qos)) {}

Mqtt::~Mqtt() { closeStream(); }

bool Mqtt::closeStream() {
  if (!state->client)
    return true;
  const bool closed = mosquitto_disconnect(state->client.get()) == MOSQ_ERR_SUCCESS;
  state->client.reset();
  return closed;
}

HttpResult Mqtt::post(const QByteArray &body, Clock::time_point deadline, int snapshot) {
  auto &self = *state;
  const auto start = Clock::now();
  const auto end = std::min(deadline, start + seconds(5));
  const auto suffix = QByteArray::number(snapshot);
  const auto request = self.topic + "/cpp/to-java/" + suffix;
  self.expected = self.topic + "/java/to-cpp/" + suffix;
  self.reply.reset();
  self.published.reset();
  QJsonObject trace{{"protocol", "mqtt"},
                    {"mqtt_qos", self.qos},
                    {"published", false},
                    {"request_topic", QString::fromLatin1(request)},
                    {"response_topic", QString::fromLatin1(self.expected)},
                    {"request_bytes", QString::number(body.size())}};
  const bool connected = self.client || self.connect(end);
  const auto sent = Clock::now();
  const bool success =
      connected && sent < end && body.size() > 0 && body.size() <= bodyLimit &&
      mosquitto_publish(self.client.get(), nullptr, request.constData(), int(body.size()), body.constData(),
                        self.qos, false) == MOSQ_ERR_SUCCESS &&
      self.waitUntil(end, [&] { return self.published.has_value() && self.reply.has_value(); });
  trace.insert("mqtt_session", self.session);
  const auto elapsed = [](auto duration) {
    return QString::number(duration_cast<nanoseconds>(duration).count());
  };
  if (self.published) {
    trace.insert("published", true);
    trace.insert("request_publish_ns", elapsed(*self.published - sent));
    if (self.qos > 0)
      trace.insert("request_broker_ack_ns", elapsed(*self.published - sent));
  }
  if (!success) {
    trace.insert("reason", self.stop.stop_requested() ? "cancelled"
                           : connected                ? "mqtt_delivery"
                                                      : "mqtt_connect");
    closeStream();
    self.reply.reset();
    self.received = Clock::now();
  } else {
    trace.insert("response_bytes", QString::number(self.replyBytes));
  }
  trace.insert("response_ns", elapsed(self.received - start));
  return {trace, std::move(self.reply), self.received};
}
} // namespace benchmark
