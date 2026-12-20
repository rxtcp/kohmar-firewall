#pragma once

#include "https.h"
#include "ipc_ring.h"
#include <memory>
#include <stop_token>

namespace benchmark {
class MappedLink {
public:
  MappedLink(std::stop_token stop, uint32_t generation) : stop(stop), generation(generation) {}
  HttpResult post(const QByteArray &body, Clock::time_point deadline);
  bool closeStream();

private:
  std::stop_token stop;
  uint32_t generation;
  std::unique_ptr<kohmar_ring, decltype(&kohmar_ring_close)> handle{nullptr, &kohmar_ring_close};
  QByteArray buffer{1024 * 1024, Qt::Uninitialized};
  bool broken{};
};
} // namespace benchmark
