#include "device_client.h"

#include <QFile>
#include <QFileInfo>
#include <QDir>
#include <QJsonDocument>
#include <QNetworkReply>
#include <QRegularExpression>
#include <QSslKey>
#include <QUuid>

namespace device {
std::optional<Connection> Connection::read(const QString &path, QString &error) {
  QFile file(path);
  if (!file.open(QIODevice::ReadOnly)) {
    error = file.errorString();
    return std::nullopt;
  }
  if (file.size() > 16384) {
    error = "Device configuration exceeds 16 KiB";
    return std::nullopt;
  }
  const auto json = QJsonDocument::fromJson(file.readAll());
  const auto config = json.object();
  const auto format = wireFormat(config.value("wire_format").toString("json"));
  if (!format || (config.contains("wire_format") && !config.value("wire_format").isString())) {
    error = "Unsupported device wire format";
    return std::nullopt;
  }
  const auto id = config.value("device_id").toString();
  const QUrl endpoint(config.value("endpoint").toString(), QUrl::StrictMode);
  if (!QRegularExpression("^[A-Za-z0-9_-]{1,64}$").match(id).hasMatch() || !endpoint.isValid() ||
      endpoint.scheme() != "https" || endpoint.host().isEmpty() || !endpoint.userInfo().isEmpty() ||
      endpoint.path() != "/device/v1/exchange" || endpoint.hasFragment() || endpoint.hasQuery()) {
    error = "Expected device_id and HTTPS endpoint ending in /device/v1/exchange";
    return std::nullopt;
  }
  const QDir directory(QFileInfo(path).absolutePath());
  const auto certificates = [&](const char *name) {
    QFile pem(directory.absoluteFilePath(config.value(name).toString()));
    return pem.open(QIODevice::ReadOnly) ? QSslCertificate::fromData(pem.read(65536))
                                         : QList<QSslCertificate>{};
  };
  const auto chain = certificates("certificate");
  const auto ca = certificates("ca_certificate");
  QFile pem(directory.absoluteFilePath(config.value("private_key").toString()));
  if (chain.isEmpty() || ca.isEmpty() || !pem.open(QIODevice::ReadOnly)) {
    error = "Cannot read the configured certificate, CA or private key";
    return std::nullopt;
  }
  const auto keyData = pem.read(65536);
  QSslKey key(keyData, QSsl::Rsa);
  if (key.isNull())
    key = QSslKey(keyData, QSsl::Ec);
  if (key.isNull()) {
    error = "Expected an unencrypted RSA or EC PEM private key";
    return std::nullopt;
  }
  auto tls = QSslConfiguration::defaultConfiguration();
  tls.setProtocol(QSsl::TlsV1_2OrLater);
  tls.setPeerVerifyMode(QSslSocket::VerifyPeer);
  tls.setCaCertificates(ca);
  tls.setLocalCertificateChain(chain);
  tls.setPrivateKey(key);
  return Connection{id, endpoint, tls, *format};
}

Client::Client(AdsApplication &application, Connection connection, QString journal, Lifecycle lifecycle)
    : connection(std::move(connection)), boot(QUuid::createUuid().toString(QUuid::WithoutBraces)),
      reporter(application) {
  if (!journal.isEmpty())
    commands = std::make_unique<Commands>(application, this->connection.id, boot, std::move(journal),
                                          std::move(lifecycle));
  timer.setInterval(2000);
  connect(&timer, &QTimer::timeout, this, [this] { poll(); });
}

Client::~Client() {
  if (inFlight) {
    disconnect(inFlight, nullptr, this, nullptr);
    inFlight->abort();
  }
}

void Client::start() {
  timer.start();
  poll();
}

void Client::poll() {
  if (inFlight)
    return;
  const auto events = reporter.queue().batch();
  const auto expectedAck =
      events.isEmpty() ? QStringLiteral("0") : events.last().toObject().value("sequence").toString();
  auto snapshot = reporter.snapshot();
  QJsonArray capabilities{"telemetry"};
  QJsonArray results;
  if (commands) {
    capabilities.append("commands");
    capabilities.append("firewall_mode");
    capabilities.append("mode_guard");
    capabilities.append("alert_review");
    capabilities.append("policy_networks");
    if (commands->managed())
      capabilities.append("lifecycle");
    const auto extra = commands->snapshot();
    for (auto property = extra.constBegin(); property != extra.constEnd(); ++property)
      snapshot.insert(property.key(), property.value());
    results = commands->results();
  }
  const auto filter = snapshot.value("filter").toObject();
  const bool active = filter.value("enabled").toBool() && filter.value("configured").toBool();
  const bool ready = filter.value("hooks_active").toBool() && snapshot.value("capture_active").toBool();
  snapshot.insert("mode", !ready                                  ? "unknown"
                          : !active                               ? "monitoring"
                          : filter.value("policy_ready").toBool() ? "protection"
                                                                  : "unknown");
  auto frame = exchange(connection.id, boot, snapshot, events, capabilities, results);
  frame.insert("snapshot_sequence", QString::number(++snapshotSequence));
  const auto body = encodeFrame(connection.format, frame);
  if (body.isEmpty() || body.size() > maxBodyBytes)
    return;
  QNetworkRequest request(connection.endpoint);
  request.setSslConfiguration(connection.tls);
  request.setTransferTimeout(5000);
  request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
  request.setHeader(QNetworkRequest::ContentTypeHeader, mediaType(connection.format));
  auto *reply = network.post(request, body);
  inFlight = reply;
  reply->setReadBufferSize(maxBodyBytes + 1);
  connect(reply, &QIODevice::readyRead, this, [reply] {
    if (reply->bytesAvailable() > maxBodyBytes)
      reply->abort();
  });
  connect(reply, &QNetworkReply::finished, this, [this, reply, expectedAck] {
    inFlight = nullptr;
    reply->deleteLater();
    const auto status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    const auto response = decodeFrame(connection.format, reply->readAll());
    const bool acknowledged = status == 200 && reply->error() == QNetworkReply::NoError &&
                              response.value("version").toInt() == protocolVersion &&
                              response.value("boot_id").toString() == boot &&
                              response.value("ack_sequence").toString() == expectedAck;
    if (acknowledged) {
      reporter.queue().acknowledge(expectedAck);
      if (commands)
        commands->receive(response.value("commands").toArray(), response.value("result_ack").toArray());
      if (!connected)
        qInfo("adsd web exchange confirmed");
      reportedFailure = false;
    } else if (!reportedFailure) {
      qWarning("adsd web exchange unavailable (HTTP %d, Qt network error %d)", status, int(reply->error()));
      reportedFailure = true;
    }
    connected = acknowledged;
  });
}
} // namespace device
