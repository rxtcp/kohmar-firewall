#pragma once

#include "https.h"
#include <memory>

namespace benchmark {
bool rabbitAvailable();

class Rabbit {
public:
  Rabbit(quint16 port, std::stop_token stop, const QJsonObject &identity);
  ~Rabbit();

  HttpResult post(const QByteArray &body, Clock::time_point end, int snapshot);
  bool closeStream();

private:
  struct State;
  std::unique_ptr<State> state;
};
} // namespace benchmark
