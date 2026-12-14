#include "capture_transport.h"
#include "../Platform/config/ConfigReader.h"

#include <QCoreApplication>
#include <QDebug>
#include <QFile>
#include <QFileInfo>
#include <QScopeGuard>
#include <cstring>
#include <fcntl.h>
#include <map>
#include <sys/mman.h>
#include <unistd.h>

CaptureTransport::~CaptureTransport() {
  requestStop();
  join();
}

bool CaptureTransport::configure(const QString &configPath) {
  if (!QFileInfo(configPath).isFile()) {
    reportFailure(QString("Cannot read readerd.conf (%1)").arg(configPath));
    return false;
  }
  ConfigReader config(QFile::encodeName(configPath).constData());
  if (!config.isOk()) {
    reportFailure(QString("Cannot read readerd.conf (%1)").arg(configPath));
    return false;
  }

  std::map<std::string, std::string> properties;
  config.getAllGlobalProperties(properties);
  for (const auto &[key, value] : properties) {
    // The ring now advertises its size. Older installations still have this key.
    if (key != "max_buffer_memory" && key != "buffer_delay" && key != "logging" &&
        key != "sniffer_memory_map_size") {
      reportFailure(
          QString("Unknown readerd.conf option: %1 (%2)").arg(QString::fromStdString(key), configPath));
      return false;
    }
  }
  const auto number = [&](const char *key, int fallback) {
    return properties.count(key) ? config.getGlobalProperty(key, -1) : fallback;
  };
  const int bufferLength = number("max_buffer_memory", 40 * 1024 * 1024);
  pollDelay = number("buffer_delay", 100);
  const auto logging = config.getGlobalProperty("logging", "on");
  if (bufferLength < static_cast<int>(sizeof(CapturedPacket)) || bufferLength > ADS_MAX_RING_BYTES) {
    reportFailure(QString("Invalid max_buffer_memory in readerd.conf (%1)").arg(configPath));
    return false;
  }
  if (pollDelay < 1 || pollDelay > 60000) {
    reportFailure(QString("Invalid buffer_delay in readerd.conf (%1)").arg(configPath));
    return false;
  }
  if (logging != "on" && logging != "off") {
    reportFailure(QString("Invalid logging in readerd.conf (%1)").arg(configPath));
    return false;
  }
  try {
    packets.resize(static_cast<std::size_t>(bufferLength) / sizeof(CapturedPacket));
  } catch (const std::bad_alloc &) {
    reportFailure("Cannot allocate the configured packet buffer");
    return false;
  }

  logPackets = logging == "on";
  return true;
}

void CaptureTransport::start(std::function<void()> consume) {
  try {
    packetWorker = std::make_unique<StdThread>();
    ringWorker = std::make_unique<StdThread>();
    const auto onFailure = [this](const QString &message) {
      requestStop();
      reportFailure(
          QCoreApplication::translate("PacketReceiver", "Packet capture worker failed: %1").arg(message));
    };
    QObject::connect(packetWorker.get(), &StdThread::workerFailed, this, onFailure, Qt::DirectConnection);
    QObject::connect(ringWorker.get(), &StdThread::workerFailed, this, onFailure, Qt::DirectConnection);
    packetWorker->start(std::move(consume));
    ringWorker->start([this] { readRing(); });
  } catch (const std::exception &error) {
    requestStop();
    join();
    reportFailure(QCoreApplication::translate("PacketReceiver", "Cannot start packet capture workers: %1")
                      .arg(QString::fromLocal8Bit(error.what())));
  }
}

void CaptureTransport::requestStop() {
  {
    std::lock_guard lock(mutex);
    stopping = true;
  }
  ready.notify_all();
  wakeReader.notify_all();
}

void CaptureTransport::join() {
  if (ringWorker)
    ringWorker->wait();
  if (packetWorker)
    packetWorker->wait();
}

__u64 CaptureTransport::sequence() const {
  std::lock_guard lock(mutex);
  if (ring)
    if (const auto observed = ring->publication())
      return observed->sequence;
  return readThrough;
}

CaptureTransport::Event CaptureTransport::next(Clock::time_point deadline) {
  std::unique_lock lock(mutex);
  const bool packetReady = ready.wait_until(lock, deadline, [this] { return stopping || queued; });
  if (stopping)
    return Stopped{};
  if (!packetReady) {
    const auto published = ring ? ring->publication() : std::nullopt;
    // An empty queue can mean that the reader has yet to poll the ring.
    if (ring && (!published || published->sequence > readThrough)) {
      pollRequested = true;
      wakeReader.notify_one();
      ready.wait_for(lock, std::chrono::milliseconds(10));
      return PollRequested{};
    }
    return Idle{published};
  }

  // The result owns the bytes so the producer can reuse the slot after unlocking.
  Event packet{packets[head]};
  head = (head + 1) % packets.size();
  --queued;
  return packet;
}

void CaptureTransport::readRing() {
  const auto waitForPoll = [this](std::chrono::milliseconds delay) {
    std::unique_lock<std::mutex> lock(mutex);
    wakeReader.wait_for(lock, delay, [this] { return stopping || pollRequested; });
    pollRequested = false;
  };
  int fd = -1;
  while (!stopping && fd < 0) {
    fd = open(ADS_CAPTURE_DEVICE, O_RDWR | O_CLOEXEC);
    if (fd >= 0)
      break;
    const auto error = errno;
    if (error == EINTR)
      continue;
    reportFailure(QString("open /dev/ads_sniff_mmap: %1").arg(strerror(error)));
    if (error != ENOENT && error != ENODEV && error != EBUSY)
      return;
    waitForPoll(std::chrono::milliseconds(200));
  }
  if (fd < 0)
    return;
  bool live = false;
  const size_t mappedSize = PacketRingReader::mappingSize(fd, &live);
  if (!mappedSize) {
    const int error = errno;
    close(fd);
    reportFailure(QString("read /dev/ads_sniff_mmap layout: %1").arg(strerror(error)));
    return;
  }

  void *address = mmap(nullptr, mappedSize, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  const int mapError = errno;
  close(fd);
  if (address == MAP_FAILED) {
    reportFailure(QString("mmap /dev/ads_sniff_mmap: %1").arg(strerror(mapError)));
    return;
  }

  const auto unmap = [mappedSize](char *data) { munmap(data, mappedSize); };
  std::unique_ptr<char, decltype(unmap)> mapping(static_cast<char *>(address), unmap);
  PacketRingReader mappedRing({mapping.get(), mappedSize});
  if (!mappedRing.compatible()) {
    reportFailure("Incompatible packet ring. Use ADS and the kernel module from the same revision.");
    return;
  }
  std::optional<PacketRingReader::Publication> initial;
  while (!stopping && !(initial = mappedRing.publication()))
    waitForPoll(std::chrono::milliseconds(pollDelay));
  if (!initial)
    return;
  if (live)
    mappedRing.skipPublished(*initial);
  {
    std::lock_guard<std::mutex> lock(mutex);
    ring = &mappedRing;
    readThrough = mappedRing.consumedSequence();
  }
  // The reader owns the mapping. Clear the borrowed pointer under mutex
  // before the local ring and mapping are destroyed.
  const auto detach = qScopeGuard([this] {
    std::lock_guard<std::mutex> lock(mutex);
    ring = nullptr;
  });
  clearFailure();
  __u64 producerLosses = live ? initial->dropped : 0;
  while (!stopping) {
    const auto observed = mappedRing.publication();
    if (!observed) {
      waitForPoll(std::chrono::milliseconds(pollDelay));
      continue;
    }
    if (observed->dropped >= producerLosses)
      kernelLosses += observed->dropped - producerLosses;
    producerLosses = observed->dropped;
    const auto skipped = mappedRing.readAvailable(
        *observed, stopping, [this](std::span<const char> payload, AdsCaptureInfo info, __u64 sequence) {
          {
            std::lock_guard<std::mutex> lock(mutex);
            ++capturedPackets;
            auto &queue = packets;
            if (queued == queue.size()) {
              ++queueLosses;
              return;
            }
            auto &packet = queue[(head + queued) % queue.size()];
            std::memcpy(packet.bytes.data(), payload.data(), payload.size());
            static_assert(ADS_CAPTURE_BYTES <= std::numeric_limits<decltype(packet.length)>::max());
            packet.length = static_cast<decltype(packet.length)>(payload.size());
            packet.info = info;
            packet.sequence = sequence;
            ++queued;
          }
          ready.notify_one();
        });
    ringLosses += skipped;
    {
      std::lock_guard<std::mutex> lock(mutex);
      readThrough = mappedRing.consumedSequence();
    }
    ready.notify_one();
    waitForPoll(std::chrono::milliseconds(pollDelay));
  }
}

void CaptureTransport::reportFailure(const QString &message) {
  {
    std::lock_guard lock(mutex);
    if (failure == message)
      return;
    failure = message;
  }
  qWarning().noquote() << message;
  emit failed(message);
}

void CaptureTransport::clearFailure() {
  {
    std::lock_guard lock(mutex);
    if (failure.isEmpty())
      return;
    failure.clear();
  }
  emit recovered();
}

QString CaptureTransport::error() const {
  std::lock_guard lock(mutex);
  return failure;
}

void CaptureTransport::readStatistics(detection::CaptureStatistics &statistics) const {
  std::lock_guard lock(mutex);
  statistics.captureQueueDepth = queued;
  statistics.capturedPackets = capturedPackets;
  statistics.captureActive = ring != nullptr;
  statistics.kernelCaptureLosses = kernelLosses.load();
  statistics.ringSlotsSkipped = ringLosses.load();
  statistics.captureQueueLosses = queueLosses.load();
}
