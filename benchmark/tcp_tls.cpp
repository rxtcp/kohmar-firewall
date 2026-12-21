#include "tcp_tls.h"

#include "../ADS/daemon/device_protocol.h"
#include "wire.h"
#include <QCryptographicHash>
#include <QtEndian>
#include <algorithm>

namespace benchmark {
namespace {
using namespace std::chrono;
constexpr auto version = "\x08\x01";
constexpr auto slice = milliseconds(50);

milliseconds remaining(Clock::time_point until) {
  return std::max(milliseconds(0), ceil<milliseconds>(until - Clock::now()));
}

QString elapsed(Clock::time_point start) {
  return QString::number(duration_cast<nanoseconds>(Clock::now() - start).count());
}

QString digest(const QByteArray &body) {
  return QString::fromLatin1(QCryptographicHash::hash(body, QCryptographicHash::Sha256).toHex());
}
} // namespace

TlsFrames::TlsFrames(quint16 port, const QJsonObject &transport, std::stop_token stop)
    : port(port), stop(stop), host(configureTlsSocket(socket, transport)) {}

bool TlsFrames::connect(Clock::time_point until, QJsonObject &trace) {
  socket.abort();
  const auto start = Clock::now();
  socket.connectToHost(host, port);
  if (!socket.waitForConnected(int(remaining(until).count()))) {
    failure = "connect";
    return false;
  }
  socket.setSocketOption(QAbstractSocket::LowDelayOption, 1);
  trace.insert("tcp_ns", elapsed(start));
  const auto encryption = Clock::now();
  socket.startClientEncryption();
  while (!socket.isEncrypted() && remaining(until).count() && !stop.stop_requested()) {
    if (!socket.waitForEncrypted(int(std::min(remaining(until), slice).count())) &&
        socket.error() != QAbstractSocket::SocketTimeoutError)
      break;
  }
  if (!socket.isEncrypted()) {
    failure = stop.stop_requested() ? "cancelled" : "handshake";
    return false;
  }
  trace.insert("tls_ns", elapsed(encryption));
  ++session;
  return true;
}

QByteArray TlsFrames::read(qsizetype size, Clock::time_point until) {
  QByteArray bytes(size, Qt::Uninitialized);
  qsizetype offset = 0;
  while (offset < size && !stop.stop_requested() && remaining(until).count()) {
    if (!socket.bytesAvailable() &&
        !socket.waitForReadyRead(int(std::min(remaining(until), slice).count()))) {
      if (socket.state() == QAbstractSocket::ConnectedState &&
          socket.error() == QAbstractSocket::SocketTimeoutError)
        continue;
      break;
    }
    const auto count = socket.read(bytes.data() + offset, size - offset);
    if (count < 0)
      break;
    offset += count;
  }
  if (offset != size && (stop.stop_requested() || !remaining(until).count()))
    failure = stop.stop_requested() ? "cancelled" : "timeout";
  bytes.resize(offset);
  return bytes;
}

QJsonObject TlsFrames::exchange(const QByteArray &body, Clock::time_point until, QJsonObject &trace) {
  QByteArray frame(sizeof(quint32), Qt::Uninitialized);
  qToBigEndian(quint32(body.size()), frame.data());
  frame += body;
  if (socket.write(frame) != frame.size()) {
    failure = "write";
    return {};
  }
  trace.insert("request_frame_bytes", QString::number(frame.size()));
  trace.insert("request_sha256", digest(body));
  const auto header = read(sizeof(quint32), until);
  if (header.size() != sizeof(quint32)) {
    if (failure.isEmpty())
      failure = header.isEmpty() ? "closed" : "truncated_header";
    return {};
  }
  const auto length = qFromBigEndian<quint32>(header.constData());
  if (length < 2 || length > device::maxBodyBytes) {
    failure = "body_limit";
    return {};
  }
  auto reply = read(2, until);
  if (reply.size() == 2 && reply != version) {
    failure = "protocol_version";
    return {};
  }
  if (reply.size() == 2)
    reply += read(length - 2, until);
  if (reply.size() != length) {
    if (failure.isEmpty())
      failure = "truncated_body";
    return {};
  }
  trace.insert("response_bytes", QString::number(length));
  trace.insert("response_frame_bytes", QString::number(length + sizeof(quint32)));
  trace.insert("response_sha256", digest(reply));
  const auto start = Clock::now();
  auto decoded = wire::decode(reply);
  trace.insert("decode_ns", elapsed(start));
  if (decoded.isEmpty())
    failure = "protobuf_reply";
  return decoded;
}

bool TlsFrames::closeStream() {
  if (socket.state() == QAbstractSocket::UnconnectedState)
    return true;
  socket.disconnectFromHost();
  if (socket.state() == QAbstractSocket::UnconnectedState || socket.waitForDisconnected(200))
    return true;
  socket.abort();
  return false;
}

HttpResult TlsFrames::post(const QByteArray &body, Clock::time_point end) {
  const auto start = Clock::now();
  const auto until = std::min(end, start + seconds(5));
  const bool reused = socket.isEncrypted() && socket.state() == QAbstractSocket::ConnectedState;
  QJsonObject trace{{"protocol", "tcp"},
                    {"framing", "uint32be:protobuf-v1"},
                    {"reused", reused},
                    {"request_bytes", QString::number(body.size())}};
  QJsonObject answer;
  failure.clear();
  if (body.size() < 2 || body.size() > device::maxBodyBytes) {
    failure = "body_limit";
  } else if (reused || connect(until, trace)) {
    trace.insert("session", session);
    traceTlsSocket(trace, socket);
    answer = exchange(body, until, trace);
  }
  trace.insert("response_ns", elapsed(start));
  const auto received = Clock::now();
  if (!answer.isEmpty())
    return {trace, answer, received};
  trace.insert("reason", failure);
  socket.abort();
  return {trace, {}, received};
}
} // namespace benchmark
