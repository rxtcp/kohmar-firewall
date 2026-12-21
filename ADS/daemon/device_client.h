#ifndef ADS_DEVICE_CLIENT_H
#define ADS_DEVICE_CLIENT_H

#include "device_reporter.h"
#include "device_commands.h"
#include "device_wire.h"

#include <memory>

#include <QNetworkAccessManager>
#include <QSslConfiguration>
#include <QTimer>
#include <QUrl>

#include <optional>

namespace device {
struct Connection {
  QString id;
  QUrl endpoint;
  QSslConfiguration tls;
  WireFormat format = WireFormat::Json;
  static std::optional<Connection> read(const QString &path, QString &error);
};

class Client final : public QObject {
public:
  Client(AdsApplication &application, Connection connection, QString journal = {}, Lifecycle lifecycle = {});
  ~Client() override;
  void start();
  bool exchangeConfirmed() const { return connected; }

private:
  void poll();
  const Connection connection;
  const QString boot;
  Reporter reporter;
  std::unique_ptr<Commands> commands;
  QNetworkAccessManager network;
  QTimer timer;
  QNetworkReply *inFlight = nullptr;
  quint64 snapshotSequence = 0;
  bool connected = false;
  bool reportedFailure = false;
};
} // namespace device
#endif
