#include "https.h"
#include "websocket.h"
#include "wire.h"
#include "../ADS/daemon/device_protocol.h"
#include <QFile>
#include <QHostAddress>
#include <QJsonDocument>
#include <QNetworkProxy>
#include <QSslCipher>
#include <QSslKey>
#include <QSslConfiguration>
#include <algorithm>
#include <stdexcept>

namespace benchmark {
namespace {
using namespace std::chrono;
int remaining(Clock::time_point until) {
  return int(std::max<qint64>(0, ceil<milliseconds>(until - Clock::now()).count()));
}

QString elapsed(Clock::time_point begin) {
  return QString::number(duration_cast<nanoseconds>(Clock::now() - begin).count());
}

// Qt's OpenSSL backend uses OpenSSL aliases for TLS 1.2. Compare IANA names with JSSE.
QString cipherName(const QSslCipher &cipher) {
  const auto name = cipher.name();
  if (name == "ECDHE-RSA-AES256-GCM-SHA384")
    return "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384";
  if (name == "ECDHE-RSA-AES128-GCM-SHA256")
    return "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256";
  if (name == "ECDHE-RSA-CHACHA20-POLY1305")
    return "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256";
  return name;
}

QByteArray credential(const QString &name) {
  QFile file(name);
  if (!file.open(QFile::ReadOnly) || file.size() > 65536)
    throw std::runtime_error("credential");
  return file.readAll();
}
} // namespace

QString configureTlsSocket(QSslSocket &socket, const QJsonObject &transport) {
  QSslConfiguration config = QSslConfiguration::defaultConfiguration();
  config.setProtocol(transport["security"] == "mtls12" ? QSsl::TlsV1_2 : QSsl::TlsV1_2OrLater);
  config.setPeerVerifyMode(QSslSocket::VerifyPeer);
  config.setCaCertificates(QSslCertificate::fromData(credential("ca.pem")));
  config.setLocalCertificateChain(QSslCertificate::fromData(credential("device.pem")));
  config.setPrivateKey(QSslKey(credential("device.key"), QSsl::Rsa));
  socket.setProxy(QNetworkProxy::NoProxy);
  socket.setSslConfiguration(config);
  QString host{"127.0.0.1"};
  if (QFile::exists("node.ip")) {
    host = QString::fromLatin1(credential("node.ip"));
    const QHostAddress address(host);
    if (address.protocol() != QAbstractSocket::IPv4Protocol || !address.isPrivateUse() ||
        address.toString() != host)
      throw std::runtime_error("credential");
  }
  socket.setPeerVerifyName(host);
  socket.setReadBufferSize(device::maxBodyBytes + 16384);
  return host;
}

void traceTlsSocket(QJsonObject &trace, const QSslSocket &socket) {
  trace.insert("client", socket.localAddress().toString());
  trace.insert("server", socket.peerAddress().toString());
  trace.insert("client_port", socket.localPort());
  trace.insert("server_port", socket.peerPort());
  trace.insert("cipher", cipherName(socket.sessionCipher()));
  trace.insert("tls", socket.sessionCipher().protocolString());
}

Https::Https(quint16 port, const QJsonObject &transport, std::stop_token stop)
    : port(port), compressed(transport["compression"] == "deflate_request"),
      stream(transport["protocol"] == "wss"), holdMs(transport["hold_ms"].toInt()),
      sseRest(transport["notification"] == "sse"), stop(stop), host(configureTlsSocket(socket, transport)) {}

QByteArray Https::readBody(QJsonObject &trace, Clock::time_point end) {
  const bool longPoll = holdMs > 0;
  QByteArray bytes;
  qsizetype start = -1;
  int length = -1;
  bool media = false;
  while (remaining(end) > 0 && !stop.stop_requested()) {
    const auto wait = longPoll ? std::min(remaining(end), 50) : remaining(end);
    if (!socket.bytesAvailable() && !socket.waitForReadyRead(wait)) {
      if (longPoll && socket.state() == QAbstractSocket::ConnectedState &&
          socket.error() == QAbstractSocket::SocketTimeoutError)
        continue;
      return {};
    }
    bytes += socket.readAll();
    if (start < 0) {
      auto boundary = bytes.indexOf("\r\n\r\n");
      if (boundary < 0 && bytes.size() <= 16384)
        continue;
      if (boundary < 0 || boundary > 16384 || !bytes.startsWith("HTTP/1.1 200 "))
        return {};
      trace.insert("http", "HTTP/1.1");
      for (auto line : bytes.first(boundary).split('\n')) {
        line = line.trimmed().toLower();
        if (line.startsWith("content-type:")) {
          if (media || line.sliced(13).trimmed() != wire::media)
            return {};
          media = true;
        }
        if (line.startsWith("transfer-encoding:"))
          return {};
        if (line.startsWith("content-length:")) {
          if (length >= 0)
            return {};
          bool ok = false;
          length = line.sliced(15).trimmed().toInt(&ok);
          if (!ok || length <= 0 || length > device::maxBodyBytes)
            return {};
        }
        if (longPoll && line.startsWith("x-benchmark-poll-wait-ns:")) {
          bool ok = false;
          const auto duration = line.sliced(25).trimmed().toULongLong(&ok);
          if (!ok || trace.contains("poll_wait_ns"))
            return {};
          trace.insert("poll_wait_ns", QString::number(duration));
        }
        if (longPoll && line.startsWith("x-benchmark-poll-outcome:")) {
          const auto outcome = line.sliced(25).trimmed();
          if (trace.contains("poll_outcome") ||
              (outcome != "command" && outcome != "timeout" && outcome != "immediate"))
            return {};
          trace.insert("poll_outcome", QString::fromLatin1(outcome));
        }
      }
      if (length < 0 || !media ||
          (longPoll && (!trace.contains("poll_wait_ns") || !trace.contains("poll_outcome"))))
        return {};
      start = boundary + 4;
    }
    if (bytes.size() > start + length)
      return {};
    if (bytes.size() == start + length) {
      trace.insert("response_http_bytes", QString::number(bytes.size()));
      trace.insert("response_bytes", QString::number(length));
      return bytes.sliced(start);
    }
  }
  return {};
}

bool Https::closeStream() { return socket.isEncrypted() && websocket::close(socket); }

HttpResult Https::post(const QByteArray &body, Clock::time_point end) {
  const auto started = Clock::now();
  end = std::min(end, started + std::chrono::seconds(5));
  const bool reused = socket.isEncrypted() && socket.state() == QAbstractSocket::ConnectedState;
  HttpResult result{{{"reused", reused}, {"request_bytes", QString::number(body.size())}}, {}, {}};
  auto &trace = result.trace;
  if (!reused) {
    socket.abort();
    socket.connectToHost(host, port);
    if (!socket.waitForConnected(remaining(end)))
      return result;
    trace.insert("tcp_ns", elapsed(started));
    const auto tls = Clock::now();
    socket.startClientEncryption();
    if (!socket.waitForEncrypted(remaining(end)))
      return result;
    trace.insert("tls_ns", elapsed(tls));
  }
  traceTlsSocket(trace, socket);
  trace.insert("compression", compressed ? "deflate_request" : "off");
  trace.insert("media", wire::media);
  const auto route = stream    ? "/benchmark/v1/stream"
                     : holdMs  ? "/benchmark/v1/long-poll"
                     : sseRest ? "/benchmark/v1/sse/results"
                               : wire::route;
  trace.insert("route", route);
  QByteArray raw;
  if (stream) {
    const auto hostPort = host.toLatin1() + ":" + QByteArray::number(port);
    if (reused || websocket::upgrade(socket, hostPort, end)) {
      trace.insert("upgrade", 101);
      raw = websocket::exchange(socket, body, trace, end);
    }
  } else {
    QByteArray waitHeader;
    if (holdMs > 0) {
      const auto budget = std::clamp(remaining(end) - longPollReplyReserveMs, 0, holdMs);
      trace.insert("poll_budget_ms", budget);
      waitHeader = "\r\nX-Benchmark-Poll-Budget-Ms: " + QByteArray::number(budget);
    }
    const auto request = QByteArray("POST ") + route + " HTTP/1.1\r\nHost: " + host.toLatin1() + ":" +
                         QByteArray::number(port) + (compressed ? "\r\nContent-Encoding: deflate" : "") +
                         waitHeader +
                         "\r\nConnection: keep-alive\r\nContent-Type: " + QByteArray(wire::media) +
                         "\r\nContent-Length: " + QByteArray::number(body.size()) + "\r\n\r\n" + body;
    trace.insert("request_http_bytes", QString::number(request.size()));
    if (socket.write(request) != request.size()) {
      socket.abort();
      return result;
    }
    raw = readBody(trace, end);
  }
  result.received = Clock::now();
  trace.insert("response_ns", elapsed(started));
  const auto doc = wire::decode(raw);
  trace.insert("decode_ns", elapsed(result.received));
  if (!doc.isEmpty())
    result.reply = doc;
  else
    socket.abort();
  return result;
}
} // namespace benchmark
