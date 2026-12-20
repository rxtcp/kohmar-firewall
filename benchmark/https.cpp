#include "https.h"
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

QByteArray credential(const QString &name) {
  QFile file(name);
  if (!file.open(QFile::ReadOnly) || file.size() > 65536)
    throw std::runtime_error("credential");
  return file.readAll();
}
} // namespace

Https::Https(quint16 port) : port(port) {
  QSslConfiguration config = QSslConfiguration::defaultConfiguration();
  config.setProtocol(QSsl::TlsV1_2OrLater);
  config.setPeerVerifyMode(QSslSocket::VerifyPeer);
  config.setCaCertificates(QSslCertificate::fromData(credential("ca.pem")));
  config.setLocalCertificateChain(QSslCertificate::fromData(credential("device.pem")));
  config.setPrivateKey(QSslKey(credential("device.key"), QSsl::Rsa));
  socket.setProxy(QNetworkProxy::NoProxy);
  socket.setSslConfiguration(config);
  if (QFile::exists("node.ip")) {
    host = QString::fromLatin1(credential("node.ip"));
    const QHostAddress address(host);
    if (address.protocol() != QAbstractSocket::IPv4Protocol || !address.isPrivateUse() ||
        address.toString() != host)
      throw std::runtime_error("credential");
  }
  socket.setPeerVerifyName(host);
  socket.setReadBufferSize(device::maxBodyBytes + 16384);
}

QByteArray Https::readBody(QJsonObject &trace, Clock::time_point end) {
  QByteArray bytes;
  qsizetype start = -1;
  int length = -1;
  while (remaining(end) > 0) {
    if (!socket.bytesAvailable() && !socket.waitForReadyRead(remaining(end)))
      return {};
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
      }
      if (length < 0)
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
  trace.insert("client", socket.localAddress().toString());
  trace.insert("server", socket.peerAddress().toString());
  trace.insert("client_port", socket.localPort());
  trace.insert("server_port", socket.peerPort());
  trace.insert("cipher", socket.sessionCipher().name());
  trace.insert("tls", socket.sessionCipher().protocolString());
  const auto request = QByteArray("POST /device/v1/exchange HTTP/1.1\r\nHost: ") + host.toLatin1() + ":" +
                       QByteArray::number(port) +
                       "\r\nConnection: keep-alive\r\nContent-Type: application/json\r\nContent-Length: " +
                       QByteArray::number(body.size()) + "\r\n\r\n" + body;
  trace.insert("request_http_bytes", QString::number(request.size()));
  if (socket.write(request) != request.size()) {
    socket.abort();
    return result;
  }
  const auto raw = readBody(trace, end);
  result.received = Clock::now();
  trace.insert("response_ns", elapsed(started));
  const auto doc = QJsonDocument::fromJson(raw);
  trace.insert("decode_ns", elapsed(result.received));
  if (doc.isObject())
    result.reply = doc.object();
  else
    socket.abort();
  return result;
}
} // namespace benchmark
