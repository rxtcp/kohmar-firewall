#pragma once

#include "https.h"
#include <memory>

namespace benchmark {
bool natsAvailable();

class NatsTransport {
public:
  NatsTransport(quint16 port, std::stop_token stop, const QJsonObject &identity, bool jetstream);
  ~NatsTransport();

  HttpResult post(const QByteArray &body, Clock::time_point end, int snapshot);
  bool closeStream();

private:
  struct State;
  std::unique_ptr<State> state;
};
} // namespace benchmark
