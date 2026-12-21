#pragma once

#include "https.h"

namespace benchmark {
class TlsFrames {
public:
  TlsFrames(quint16 port, const QJsonObject &transport, std::stop_token stop);
  HttpResult post(const QByteArray &body, Clock::time_point end);
  bool closeStream();

private:
  bool connect(Clock::time_point until, QJsonObject &trace);
  QByteArray read(qsizetype size, Clock::time_point until);
  QJsonObject exchange(const QByteArray &body, Clock::time_point until, QJsonObject &trace);

  QSslSocket socket;
  quint16 port;
  std::stop_token stop;
  QString host;
  int session{};
  QString failure;
};
} // namespace benchmark
