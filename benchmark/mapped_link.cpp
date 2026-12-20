#include "mapped_link.h"

#include "wire.h"
#include <algorithm>

namespace benchmark {
namespace {
using namespace std::chrono;

template <typename Operation>
int bounded(Operation operation, std::stop_token stop, Clock::time_point until) {
  while (!stop.stop_requested() && Clock::now() < until) {
    const int result = operation();
    if (result != KOHMAR_RING_TIMEOUT)
      return result;
  }
  return KOHMAR_RING_TIMEOUT;
}
} // namespace

HttpResult MappedLink::post(const QByteArray &body, Clock::time_point deadline) {
  const auto start = Clock::now();
  const auto until = std::min(deadline, start + seconds(5));
  QJsonObject trace{{"protocol", "mmap"},
                    {"session", 1},
                    {"published", false},
                    {"request_bytes", QString::number(body.size())}};
  int status = broken ? KOHMAR_RING_STALE : KOHMAR_RING_OK;
  if (!broken && !handle) {
    kohmar_ring *opened{};
    status = kohmar_ring_open("../ipc.ring", generation, KOHMAR_RING_CPP, &opened);
    handle.reset(opened);
  }
  if (status == KOHMAR_RING_OK) {
    uint64_t publication{};
    status = bounded(
        [&] {
          return kohmar_ring_send(handle.get(), body.constData(), uint32_t(body.size()), 50, &publication);
        },
        stop, until);
    if (status == KOHMAR_RING_OK) {
      trace.insert("published", true);
      trace.insert("request_publication", QString::number(publication));
      trace.insert("request_frame_bytes", QString::number(body.size() + 16));
      trace.insert("ring_peak", int(kohmar_ring_peak(handle.get())));
    }
  }
  std::optional<QJsonObject> reply;
  if (status == KOHMAR_RING_OK) {
    uint32_t length{};
    uint64_t publication{};
    status = bounded(
        [&] {
          return kohmar_ring_receive(handle.get(), buffer.data(), uint32_t(buffer.size()), 50, &length,
                                     &publication);
        },
        stop, until);
    if (status == KOHMAR_RING_OK) {
      trace.insert("response_publication", QString::number(publication));
      trace.insert("response_bytes", QString::number(length));
      trace.insert("response_frame_bytes", QString::number(length + 16));
      trace.insert("copy_bytes", QString::number(body.size() + length));
      auto decoded = wire::decode(QByteArray::fromRawData(buffer.constData(), length));
      if (!decoded.isEmpty())
        reply = std::move(decoded);
      else
        status = KOHMAR_RING_INVALID;
    }
  }
  if (status != KOHMAR_RING_OK) {
    broken = true;
    trace.insert("reason", stop.stop_requested() ? "cancelled" : "ring_error");
    trace.insert("ring_status", status);
  }
  const auto received = Clock::now();
  trace.insert("response_ns", QString::number(duration_cast<nanoseconds>(received - start).count()));
  return {trace, reply, received};
}

bool MappedLink::closeStream() {
  handle.reset();
  return !broken;
}
} // namespace benchmark
