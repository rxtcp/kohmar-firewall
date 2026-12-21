#include "zmq_link.h"

#include "../ADS/daemon/device_protocol.h"
#include "wire.h"
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QtEndian>
#include <algorithm>
#include <array>
#include <cerrno>
#include <stdexcept>
#include <utility>
#include <zmq.h>

namespace benchmark {
namespace {
using namespace std::chrono;
constexpr auto step = milliseconds(50);
constexpr auto routingId = "client-cpp";
constexpr int keySize = 40;
constexpr int hwm = 8;
constexpr int authEnvelopeReserve = 128;

QByteArray key(const QString &name) {
  QFile file(name);
  if (!file.open(QIODevice::ReadOnly) || file.size() != keySize)
    throw std::runtime_error("credential");
  return file.readAll();
}

bool createKey(const QDir &directory, const QString &name) {
  std::array<char, keySize + 1> publicKey{}, secretKey{};
  if (zmq_curve_keypair(publicKey.data(), secretKey.data()) != 0)
    return false;
  QFile secret(directory.filePath(name + ".key")), published(directory.filePath(name + ".pub"));
  return secret.open(QIODevice::WriteOnly | QIODevice::NewOnly) &&
         secret.write(secretKey.data(), keySize) == keySize && secret.flush() &&
         published.open(QIODevice::WriteOnly | QIODevice::NewOnly) &&
         published.write(publicKey.data(), keySize) == keySize && published.flush();
}
} // namespace

bool curveAvailable() {
  int major{}, minor{}, patch{};
  zmq_version(&major, &minor, &patch);
  return major == 4 && minor == 3 && patch == 5 && zmq_has("curve") == 1;
}

bool issueCurveKeys(const QString &directory) {
  QDir target(directory);
  return curveAvailable() && target.exists() && createKey(target, "router") && createKey(target, "dealer");
}

struct ZmqLink::State {
  void *context{};
  void *socket{};
  quint16 port{};
  std::stop_token stop;
  QByteArray serverKey, secretKey, publicKey;
  QByteArray reply = QByteArray(device::maxBodyBytes, Qt::Uninitialized);
  int session{};

  ~State() {
    close();
    if (context)
      zmq_ctx_term(context);
  }

  bool close() {
    if (!socket)
      return true;
    auto active = std::exchange(socket, nullptr);
    return zmq_close(active) == 0;
  }

  template <typename T> bool set(int option, T value) {
    return zmq_setsockopt(socket, option, &value, sizeof(value)) == 0;
  }
  bool set(int option, const QByteArray &value) {
    return zmq_setsockopt(socket, option, value.constData(), size_t(value.size())) == 0;
  }

  bool open() {
    socket = zmq_socket(context, ZMQ_DEALER);
    if (!socket)
      return false;
    const auto address = "tcp://127.0.0.1:" + QByteArray::number(port);
    if (!set(ZMQ_LINGER, 0) || !set(ZMQ_IMMEDIATE, 1) || !set(ZMQ_SNDHWM, hwm) || !set(ZMQ_RCVHWM, hwm) ||
        !set(ZMQ_MAXMSGSIZE, int64_t(device::maxBodyBytes) + authEnvelopeReserve) ||
        !set(ZMQ_ROUTING_ID, QByteArray(routingId)) || !set(ZMQ_CURVE_SERVERKEY, serverKey) ||
        !set(ZMQ_CURVE_SECRETKEY, secretKey) || !set(ZMQ_CURVE_PUBLICKEY, publicKey) ||
        zmq_connect(socket, address.constData()) != 0)
      return false;
    ++session;
    return true;
  }

  bool ready(short events, Clock::time_point end) const {
    while (!stop.stop_requested() && Clock::now() < end) {
      zmq_pollitem_t watched{socket, 0, events, 0};
      const auto remaining = std::clamp(ceil<milliseconds>(end - Clock::now()), milliseconds(0), step);
      const auto result = zmq_poll(&watched, 1, long(remaining.count()));
      if (result > 0)
        return (watched.revents & events) != 0;
      if (result < 0 && errno != EINTR)
        return false;
    }
    return false;
  }

  int receive(QByteArray &packet, bool continuation) const {
    const auto size = zmq_recv(socket, packet.data(), size_t(packet.size()), ZMQ_DONTWAIT);
    if (size < 0 || size > packet.size())
      return -1;
    int more{};
    size_t bytes = sizeof(more);
    if (zmq_getsockopt(socket, ZMQ_RCVMORE, &more, &bytes) != 0 || bool(more) != continuation)
      return -1;
    return size;
  }
};

ZmqLink::ZmqLink(quint16 port, std::stop_token stop) : state(std::make_unique<State>()) {
  state->port = port;
  state->stop = stop;
  state->serverKey = key("router.pub");
  state->publicKey = key("dealer.pub");
  state->secretKey = key("dealer.key");
  state->context = zmq_ctx_new();
  if (!state->context || zmq_ctx_set(state->context, ZMQ_MAX_SOCKETS, 4) != 0)
    throw std::runtime_error("credential");
}

ZmqLink::~ZmqLink() = default;

HttpResult ZmqLink::post(const QByteArray &body, Clock::time_point end, int snapshot) {
  const auto start = Clock::now();
  auto &s = *state;
  const auto until = std::min(start + seconds(5), end);
  const bool reused = s.socket != nullptr;
  QJsonObject trace{{"protocol", "zmq"},       {"security", "curve"},
                    {"mode", "router-dealer"}, {"routing_id", routingId},
                    {"reused", reused},        {"request_bytes", QString::number(body.size())}};
  std::optional<QJsonObject> answer;
  QString reason = "connect";
  if (reused || s.open()) {
    trace.insert("session", s.session);
    QByteArray requestId(sizeof(quint64), Qt::Uninitialized);
    qToBigEndian(quint64(snapshot), requestId.data());
    if (s.ready(ZMQ_POLLOUT, until) &&
        zmq_send(s.socket, requestId.constData(), size_t(requestId.size()), ZMQ_SNDMORE | ZMQ_DONTWAIT) ==
            requestId.size() &&
        zmq_send(s.socket, body.constData(), size_t(body.size()), ZMQ_DONTWAIT) == body.size()) {
      trace.insert("request_frame_bytes", QString::number(body.size() + requestId.size()));
      trace.insert("request_sha256",
                   QString::fromLatin1(QCryptographicHash::hash(body, QCryptographicHash::Sha256).toHex()));
      reason = "response";
      QByteArray responseId(sizeof(quint64), Qt::Uninitialized);
      if (s.ready(ZMQ_POLLIN, until) && s.receive(responseId, true) == responseId.size() &&
          responseId == requestId) {
        const auto size = s.receive(s.reply, false);
        const auto reply = size > 0 ? QByteArray::fromRawData(s.reply.constData(), size) : QByteArray{};
        trace.insert("response_bytes", QString::number(reply.size()));
        trace.insert("response_frame_bytes", QString::number(reply.size() + responseId.size()));
        trace.insert(
            "response_sha256",
            QString::fromLatin1(QCryptographicHash::hash(reply, QCryptographicHash::Sha256).toHex()));
        auto decoded = wire::decode(reply);
        if (!decoded.isEmpty())
          answer = std::move(decoded);
        else
          reason = "protobuf_reply";
      }
    } else {
      reason = "send";
    }
  }
  const auto received = Clock::now();
  if (!answer) {
    s.close();
    trace.insert("reason", s.stop.stop_requested() ? QStringLiteral("cancelled") : reason);
  }
  trace.insert("response_ns", QString::number(duration_cast<nanoseconds>(received - start).count()));
  return {trace, answer, received};
}

bool ZmqLink::closeStream() { return state->close(); }
} // namespace benchmark
