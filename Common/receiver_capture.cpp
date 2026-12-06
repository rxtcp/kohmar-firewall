#include "packet_receiver_impl.h"

#include <QFile>
#include <QFileInfo>
#include <QScopeGuard>
#include <algorithm>
#include <cstring>

void PacketReceiver::Impl::start() {
  try {
    owner.StdThread::start([this] { run(); });
  } catch (const std::system_error &error) {
    reportCaptureFailure(
        PacketReceiver::tr("Cannot start packet capture: %1").arg(QString::fromLocal8Bit(error.what())));
  }
}

void PacketReceiver::Impl::run() {
  const auto configPath = dataFiles.value("readerd.conf");
  if (!QFileInfo(configPath).isFile()) {
    reportCaptureFailure(QString("Cannot read readerd.conf (%1)").arg(configPath));
    return;
  }
  ConfigReader config(QFile::encodeName(configPath).constData());
  if (!config.isOk()) {
    reportCaptureFailure(QString("Cannot read readerd.conf (%1)").arg(configPath));
    return;
  }

  std::map<std::string, std::string> properties;
  config.getAllGlobalProperties(properties);
  for (const auto &[key, value] : properties) {
    // The ring now advertises its size. Older installations still have this key.
    if (key != "max_buffer_memory" && key != "buffer_delay" && key != "logging" &&
        key != "sniffer_memory_map_size") {
      reportCaptureFailure(
          QString("Unknown readerd.conf option: %1 (%2)").arg(QString::fromStdString(key), configPath));
      return;
    }
  }
  const auto number = [&](const char *key, int fallback) {
    return properties.count(key) ? config.getGlobalProperty(key, -1) : fallback;
  };
  const int bufferLength = number("max_buffer_memory", 40 * 1024 * 1024);
  capture.pollDelay = number("buffer_delay", 100);
  const auto logging = config.getGlobalProperty("logging", "on");
  if (bufferLength < static_cast<int>(sizeof(CapturedPacket)) || bufferLength > ADS_MAX_RING_BYTES) {
    reportCaptureFailure(QString("Invalid max_buffer_memory in readerd.conf (%1)").arg(configPath));
    return;
  }
  if (capture.pollDelay < 1 || capture.pollDelay > 60000) {
    reportCaptureFailure(QString("Invalid buffer_delay in readerd.conf (%1)").arg(configPath));
    return;
  }
  if (logging != "on" && logging != "off") {
    reportCaptureFailure(QString("Invalid logging in readerd.conf (%1)").arg(configPath));
    return;
  }
  try {
    capture.packets.resize(bufferLength / sizeof(CapturedPacket));
  } catch (const std::bad_alloc &) {
    reportCaptureFailure("Cannot allocate the configured packet buffer");
    return;
  }

  if (logging == "on")
    capture.loggerOwner = std::make_unique<PrintfLogger>();
  else
    capture.loggerOwner = std::make_unique<NullLogger>();
  logger = capture.loggerOwner.get();

  try {
    capture.outputThread = std::make_unique<OutputThread>(this);
    capture.kernelReaderThread = std::make_unique<KernelDataReaderThread>(this);
    const auto failure = [this](const QString &message) {
      requestCaptureStop();
      reportCaptureFailure(PacketReceiver::tr("Packet capture worker failed: %1").arg(message));
    };
    QObject::connect(capture.outputThread.get(), &StdThread::workerFailed, &owner, failure,
                     Qt::DirectConnection);
    QObject::connect(capture.kernelReaderThread.get(), &StdThread::workerFailed, &owner, failure,
                     Qt::DirectConnection);
    capture.outputThread->start([thread = capture.outputThread.get()] { thread->run(); });
    capture.kernelReaderThread->start([thread = capture.kernelReaderThread.get()] { thread->run(); });
  } catch (const std::exception &error) {
    requestCaptureStop();
    if (capture.outputThread)
      capture.outputThread->wait();
    reportCaptureFailure(PacketReceiver::tr("Cannot start packet capture workers: %1")
                             .arg(QString::fromLocal8Bit(error.what())));
  }
}

void PacketReceiver::Impl::requestCaptureStop() {
  {
    std::lock_guard<std::mutex> lock(capture.mutex);
    capture.stopping = true;
  }
  capture.ready.notify_all();
  capture.wakeReader.notify_all();
}

void PacketReceiver::Impl::stop() {
  requestCaptureStop();
  owner.wait();
  if (capture.kernelReaderThread)
    capture.kernelReaderThread->wait();
  if (capture.outputThread)
    capture.outputThread->wait();
}

__u64 PacketReceiver::Impl::captureSequence() const {
  if (capture.ring)
    if (const auto observed = capture.ring->publication())
      return observed->sequence;
  return capture.readThrough;
}

void PacketReceiver::Impl::OutputThread::run() {
  auto &pipeline = receiver->capture;
  std::unique_lock<std::mutex> lock(pipeline.mutex);
  while (true) {
    const auto idleDeadline = Clock::now() + FlowWindow::duration;
    const auto deadline = window.count() ? std::min(idleDeadline, window.deadline()) : idleDeadline;
    const bool ready = pipeline.ready.wait_until(
        lock, deadline, [&pipeline] { return pipeline.stopping || pipeline.queued; });
    if (pipeline.stopping)
      return;
    if (!ready) {
      auto published = pipeline.ring ? pipeline.ring->publication() : std::nullopt;
      if (window.count() && pipeline.ring && (!published || published->sequence > pipeline.readThrough)) {
        pipeline.pollRequested = true;
        pipeline.wakeReader.notify_one();
        pipeline.ready.wait_for(lock, std::chrono::milliseconds(10));
        continue;
      }
      lock.unlock();
      {
        std::lock_guard<std::mutex> processing(receiver->processingMutex);
        const auto now = Clock::now();
        if (published &&
            (published->sequence > lastCaptureSequence || published->dropped != lastProducerLosses))
          resetAfterCaptureGap(published->sequence, published->dropped);
        if (window.expired(now)) {
          if (flowGeneration == receiver->flowGeneration)
            finishFlowWindow(true);
          else
            window.clear();
        }
        expireConnections(now, true);
      }
      lock.lock();
      continue;
    }

    const auto packet = pipeline.packets[pipeline.head];
    pipeline.head = (pipeline.head + 1) % pipeline.packets.size();
    --pipeline.queued;
    lock.unlock();
    const auto capturedAt = packet.info.captured_at_ns
                                ? Clock::time_point(std::chrono::nanoseconds(packet.info.captured_at_ns))
                                : Clock::now();
    processPacket(packet.bytes.data(), packet.length, packet.info, capturedAt, packet.sequence);
    lock.lock();
  }
}

void PacketReceiver::Impl::KernelDataReaderThread::run() {
  auto &pipeline = receiver->capture;
  const auto waitForPoll = [&pipeline](std::chrono::milliseconds delay) {
    std::unique_lock<std::mutex> lock(pipeline.mutex);
    pipeline.wakeReader.wait_for(lock, delay,
                                 [&pipeline] { return pipeline.stopping || pipeline.pollRequested; });
    pipeline.pollRequested = false;
  };
  int fd = -1;
  while (!pipeline.stopping && fd < 0) {
    fd = open(ADS_CAPTURE_DEVICE, O_RDWR | O_CLOEXEC);
    if (fd >= 0)
      break;
    const auto error = errno;
    if (error == EINTR)
      continue;
    receiver->reportCaptureFailure(QString("open /dev/ads_sniff_mmap: %1").arg(strerror(error)));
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
    receiver->reportCaptureFailure(QString("read /dev/ads_sniff_mmap layout: %1").arg(strerror(error)));
    return;
  }
  const int frameCount = static_cast<int>(mappedSize / ADS_FRAME_BYTES);

  void *address = mmap(nullptr, mappedSize, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  const int mapError = errno;
  close(fd);
  if (address == MAP_FAILED) {
    receiver->reportCaptureFailure(QString("mmap /dev/ads_sniff_mmap: %1").arg(strerror(mapError)));
    return;
  }

  const auto unmap = [mappedSize](char *data) { munmap(data, mappedSize); };
  std::unique_ptr<char, decltype(unmap)> mapping(static_cast<char *>(address), unmap);
  PacketRingReader ring(mapping.get(), frameCount);
  if (!ring.compatible()) {
    receiver->reportCaptureFailure(
        "Incompatible packet ring. Use ADS and the kernel module from the same revision.");
    return;
  }
  std::optional<PacketRingReader::Publication> initial;
  while (!pipeline.stopping && !(initial = ring.publication()))
    waitForPoll(std::chrono::milliseconds(pipeline.pollDelay));
  if (!initial)
    return;
  if (live)
    ring.skipPublished(*initial);
  {
    std::lock_guard<std::mutex> lock(pipeline.mutex);
    pipeline.ring = &ring;
    pipeline.readThrough = ring.consumedSequence();
  }
  const auto detach = qScopeGuard([&pipeline] {
    std::lock_guard<std::mutex> lock(pipeline.mutex);
    pipeline.ring = nullptr;
  });
  receiver->clearCaptureFailure();
  __u64 producerLosses = live ? initial->dropped : 0;
  while (!pipeline.stopping) {
    const auto observed = ring.publication();
    if (!observed) {
      waitForPoll(std::chrono::milliseconds(pipeline.pollDelay));
      continue;
    }
    if (observed->dropped >= producerLosses)
      pipeline.kernelLosses += observed->dropped - producerLosses;
    producerLosses = observed->dropped;
    const auto skipped =
        ring.readAvailable(*observed, pipeline.stopping,
                           [&pipeline](const char *payload, int size, AdsCaptureInfo info, __u64 sequence) {
                             {
                               std::lock_guard<std::mutex> lock(pipeline.mutex);
                               auto &queue = pipeline.packets;
                               if (pipeline.queued == queue.size()) {
                                 ++pipeline.queueLosses;
                                 return;
                               }
                               auto &packet = queue[(pipeline.head + pipeline.queued) % queue.size()];
                               std::memcpy(packet.bytes.data(), payload, size);
                               packet.length = size;
                               packet.info = info;
                               packet.sequence = sequence;
                               ++pipeline.queued;
                             }
                             pipeline.ready.notify_one();
                           });
    pipeline.ringLosses += skipped;
    {
      std::lock_guard<std::mutex> lock(pipeline.mutex);
      pipeline.readThrough = ring.consumedSequence();
    }
    pipeline.ready.notify_one();
    waitForPoll(std::chrono::milliseconds(pipeline.pollDelay));
  }
}

void PacketReceiver::Impl::reportCaptureFailure(const QString &message) {
  {
    std::lock_guard<std::mutex> lock(capture.mutex);
    if (capture.failure == message)
      return;
    capture.failure = message;
  }
  qWarning().noquote() << message;
  emit owner.captureFailed(message);
}

void PacketReceiver::Impl::clearCaptureFailure() {
  {
    std::lock_guard<std::mutex> lock(capture.mutex);
    if (capture.failure.isEmpty())
      return;
    capture.failure.clear();
  }
  emit owner.captureRecovered();
}

QString PacketReceiver::Impl::captureError() {
  std::lock_guard<std::mutex> lock(capture.mutex);
  return capture.failure;
}
