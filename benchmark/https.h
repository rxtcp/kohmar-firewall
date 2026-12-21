#pragma once

#include <QJsonObject>
#include <QSslSocket>
#include <chrono>
#include <optional>

namespace benchmark {
using Clock = std::chrono::steady_clock;

struct HttpResult {
  QJsonObject trace;
  std::optional<QJsonObject> reply;
  Clock::time_point received;
};

class Https {
public:
  Https(quint16 port, const QJsonObject &transport);
  bool closeStream();
  HttpResult post(const QByteArray &body, Clock::time_point end);

private:
  QByteArray readBody(QJsonObject &trace, Clock::time_point end);
  QSslSocket socket;
  quint16 port;
  bool compressed;
  bool stream;
  bool longPoll;
  QString host{"127.0.0.1"};
};
} // namespace benchmark
