#pragma once

#include "https.h"
#include <stop_token>

namespace benchmark {
class LocalSocket {
public:
  explicit LocalSocket(std::stop_token stop) : stop(stop) {}
  ~LocalSocket();
  LocalSocket(const LocalSocket &) = delete;
  LocalSocket &operator=(const LocalSocket &) = delete;

  HttpResult post(const QByteArray &body, Clock::time_point end);
  bool closeStream();

private:
  bool ready(short events, Clock::time_point until);
  bool connect(Clock::time_point until);
  bool write(const QByteArray &data, Clock::time_point until);
  QByteArray read(qsizetype length, Clock::time_point until);

  std::stop_token stop;
  int fd{-1};
  int session{};
  QString failure;
};
} // namespace benchmark
