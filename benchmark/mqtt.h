#pragma once

#include "https.h"
#include <memory>
#include <stop_token>

namespace benchmark {
class Mqtt {
public:
  Mqtt(quint16 port, std::stop_token stop, const QJsonObject &identity, int qos);
  ~Mqtt();
  HttpResult post(const QByteArray &body, Clock::time_point deadline, int snapshot);
  bool closeStream();

private:
  struct State;
  std::unique_ptr<State> state;
};
} // namespace benchmark
