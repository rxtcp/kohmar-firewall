#ifndef ADS_CAPTURE_STATISTICS_H
#define ADS_CAPTURE_STATISTICS_H

#include <chrono>
#include <cstddef>
#include <cstdint>

namespace detection {
struct CaptureStatistics {
  std::chrono::steady_clock::time_point sampledAt;
  std::uint64_t kernelCaptureLosses = 0;
  std::uint64_t ringSlotsSkipped = 0;
  std::uint64_t captureQueueLosses = 0;
  std::uint64_t scoreQueueLosses = 0;
  std::uint64_t tcpOpeningsWithoutTracking = 0;
  std::size_t captureQueueDepth = 0;
  std::size_t scoreQueueDepth = 0;
  std::uint64_t capturedPackets = 0;  // Ring records read, including capture queue drops.
  std::uint64_t processedPackets = 0; // Valid IPv4 records observed by the packet processor.
  bool captureActive = false;
};
} // namespace detection

#endif
