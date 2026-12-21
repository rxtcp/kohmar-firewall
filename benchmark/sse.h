#pragma once

#include "https.h"

namespace benchmark {
class SseFeed {
public:
  SseFeed(quint16 port, const QJsonObject &transport, std::stop_token stop, QString attempt, bool reverse);
  HttpResult receive(Clock::time_point end);
  void reconnect();

private:
  bool open(Clock::time_point end);
  bool read(Clock::time_point end);
  bool chunk(Clock::time_point end);
  HttpResult event(QByteArray frame);
  QSslSocket socket;
  quint16 port;
  std::stop_token stop;
  QString host;
  QString attempt;
  bool reverse;
  QByteArray input;
  QByteArray events;
  quint64 lastId{};
  quint64 requestedId{};
  int lastSend{-1};
  int session{};
  int heartbeats{};
  bool connected{};
};
} // namespace benchmark
