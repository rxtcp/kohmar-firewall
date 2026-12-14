#include "packet_receiver_impl.h"
#include "../Platform/logging/PrintfLogger.h"

#include <algorithm>

void PacketReceiver::Impl::start() {
  try {
    owner.StdThread::start([this] { run(); });
  } catch (const std::system_error &error) {
    capture.reportFailure(
        PacketReceiver::tr("Cannot start packet capture: %1").arg(QString::fromLocal8Bit(error.what())));
  }
}

void PacketReceiver::Impl::run() {
  if (!capture.configure(dataFiles.value("readerd.conf")))
    return;

  loggerOwner = capture.loggingEnabled() ? std::make_unique<PrintfLogger>() : nullptr;
  logger = loggerOwner.get();
  // The worker borrows Impl until stop() joins it.
  capture.start([this] { PacketProcessor(*this).run(capture); });
}

void PacketReceiver::Impl::stop() {
  capture.requestStop();
  // Startup can still be creating the workers. Join it before joining capture.
  owner.wait();
  capture.join();
}

QString PacketReceiver::Impl::captureError() { return capture.error(); }

void PacketReceiver::Impl::PacketProcessor::run(CaptureTransport &transport) {
  while (true) {
    const auto idleDeadline = Clock::now() + FlowWindow::duration;
    const auto deadline = window.count() ? std::min(idleDeadline, window.deadline()) : idleDeadline;
    const auto event = transport.next(deadline);
    // next() releases the transport lock before processing takes processingMutex.
    if (const auto *packet = std::get_if<CaptureTransport::CapturedPacket>(&event)) {
      using Nanoseconds = std::chrono::nanoseconds;
      const auto recorded = packet->info.captured_at_ns;
      const auto capturedAt = recorded && std::in_range<Nanoseconds::rep>(recorded)
                                  ? Clock::time_point(Nanoseconds(static_cast<Nanoseconds::rep>(recorded)))
                                  : Clock::now();
      processPacket(packet->payload(), packet->info, capturedAt, packet->sequence);
    } else if (const auto *idle = std::get_if<CaptureTransport::Idle>(&event)) {
      processIdle(idle->publication);
    } else if (std::holds_alternative<CaptureTransport::Stopped>(event)) {
      return;
    }
  }
}

void PacketReceiver::Impl::PacketProcessor::processIdle(
    const std::optional<PacketRingReader::Publication> &published,
    std::optional<Clock::time_point> replayNow) {
  std::optional<FlowAssessment> flow;
  std::unique_lock processing(receiver->processingMutex);
  const auto now = replayNow ? *replayNow : Clock::now();
  if (published && (published->sequence > lastCaptureSequence || published->dropped != lastProducerLosses))
    resetAfterCaptureGap(published->sequence, published->dropped);
  if (window.expired(now)) {
    if (flowGeneration == receiver->flowGeneration)
      flow = finishFlowWindow(capture::WindowClose::Timeout);
    else
      window.clear();
  }
  expireConnections(now, true);
  processing.unlock();
  if (flow)
    publishFlowAssessment(std::move(*flow));
}
