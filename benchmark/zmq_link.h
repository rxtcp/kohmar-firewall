#pragma once

#include "https.h"
#include <memory>

namespace benchmark {
bool curveAvailable();
bool issueCurveKeys(const QString &directory);

class ZmqLink {
public:
  ZmqLink(quint16 port, std::stop_token stop);
  ~ZmqLink();
  HttpResult post(const QByteArray &body, Clock::time_point end, int snapshot);
  bool closeStream();

private:
  struct State;
  std::unique_ptr<State> state;
};
} // namespace benchmark
