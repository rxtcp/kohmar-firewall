#pragma once

#include "https.h"
#include <memory>

namespace benchmark {
bool kafkaAvailable();

class Kafka {
public:
  Kafka(quint16 port, std::stop_token stop, const QJsonObject &identity);
  ~Kafka();

  void setStopToken(std::stop_token stop);
  HttpResult post(const QByteArray &body, Clock::time_point end, int snapshot, bool bootstrap);
  bool closeStream();

private:
  struct State;
  std::unique_ptr<State> state;
};
} // namespace benchmark
