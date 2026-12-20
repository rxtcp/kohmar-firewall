#pragma once

#include "https.h"
#include <memory>
#include <stop_token>

namespace benchmark {
class Grpc {
public:
  Grpc(quint16 port, std::stop_token token);
  ~Grpc();
  HttpResult post(const QByteArray &body, Clock::time_point end, bool last);
  bool closeStream();

private:
  struct State;
  std::unique_ptr<State> state;
};
} // namespace benchmark
