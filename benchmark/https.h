#pragma once

#include <QJsonObject>
#include <QSslSocket>
#include <chrono>
#include <optional>
#include <stop_token>

namespace benchmark {
using Clock = std::chrono::steady_clock;
constexpr int longPollReplyReserveMs = 100;
QString configureTlsSocket(QSslSocket &socket, const QJsonObject &transport);
void traceTlsSocket(QJsonObject &trace, const QSslSocket &socket);

struct HttpResult {
  QJsonObject trace;
  std::optional<QJsonObject> reply;
  Clock::time_point received;
};

class Https {
public:
  Https(quint16 port, const QJsonObject &transport, std::stop_token stop);
  bool closeStream();
  HttpResult post(const QByteArray &body, Clock::time_point end);

private:
  QByteArray readBody(QJsonObject &trace, Clock::time_point end);
  QSslSocket socket;
  quint16 port;
  bool compressed;
  bool stream;
  int holdMs;
  bool sseRest;
  std::stop_token stop;
  QString host{"127.0.0.1"};
};
} // namespace benchmark
