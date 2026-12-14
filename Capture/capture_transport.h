#ifndef ADS_CAPTURE_TRANSPORT_H
#define ADS_CAPTURE_TRANSPORT_H

#include "packet_ring.h"
#include "../Detection/domain/capture_statistics.h"
#include "../Platform/qt/StdThread.h"

#include <QString>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#ifndef Q_MOC_RUN
#include <span>
#endif
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <variant>
#include <vector>

class CaptureTransport : public QObject {
  Q_OBJECT

public:
  using Clock = std::chrono::steady_clock;

  struct CapturedPacket {
    std::array<char, ADS_CAPTURE_BYTES> bytes;
    std::uint16_t length = 0;
    AdsCaptureInfo info{};
    __u64 sequence = 0;

    std::span<const char> payload() const { return std::span(bytes).first(length); }
  };
  struct Idle {
    std::optional<PacketRingReader::Publication> publication;
  };
  struct PollRequested {};
  struct Stopped {};
  using Event = std::variant<CapturedPacket, Idle, PollRequested, Stopped>;

  ~CaptureTransport() override;
  bool configure(const QString &configPath);
  bool loggingEnabled() const { return logPackets; }
  void start(std::function<void()> consume);
  void requestStop(); // Safe during startup and from a worker.
  void join();        // Called by the owner after startup finishes.

  Event next(Clock::time_point deadline);
  __u64 sequence() const;
  void reportFailure(const QString &message);
  QString error() const;
  quint64 droppedCount() const { return kernelLosses.load() + ringLosses.load() + queueLosses.load(); }
  void readStatistics(detection::CaptureStatistics &statistics) const;

signals:
  void failed(const QString &message);
  void recovered();

private:
  friend class PacketReceiverFixture;

  void readRing();
  void clearFailure();

  mutable std::mutex mutex;
  std::condition_variable ready;
  std::condition_variable wakeReader;
  std::vector<CapturedPacket> packets;
  const PacketRingReader *ring = nullptr; // Borrows the ring only under mutex.
  __u64 readThrough = 0;
  bool pollRequested = false;
  size_t head = 0;
  size_t queued = 0;
  std::uint64_t capturedPackets = 0;
  QString failure;

  int pollDelay = 0;
  bool logPackets = false;
  std::atomic<bool> stopping{false};
  std::atomic<quint64> kernelLosses{0};
  std::atomic<quint64> ringLosses{0};
  std::atomic<quint64> queueLosses{0};
  std::unique_ptr<StdThread> packetWorker;
  std::unique_ptr<StdThread> ringWorker;
};

#endif
