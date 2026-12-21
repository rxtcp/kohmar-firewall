#pragma once

#include "https.h"
#include "quic/transport.h"

namespace benchmark {
class QuicLink {
public:
  QuicLink(quint16 port, std::stop_token stop);
  ~QuicLink();
  QuicLink(const QuicLink &) = delete;
  QuicLink &operator=(const QuicLink &) = delete;

  HttpResult post(const QByteArray &body, Clock::time_point end, bool commands);
  bool closeStream();

private:
  bool establish(bool resume, Clock::time_point end);
  int waitBudget(Clock::time_point end) const;
  KohmarQuic endpoint{};
  quint16 port{};
  std::stop_token stop;
  int session{};
  int resumed{};
  QByteArray reply;
};
} // namespace benchmark
