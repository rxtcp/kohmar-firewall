#include "capture_evaluation.h"
#include "../Capture/offline_profile.h"
#include "../Capture/pcap_source.h"
#include "adapters/capture_scores.h"

#include <QCryptographicHash>
#include <cerrno>
#include <cstring>
#include <netinet/in.h>
#include <sys/resource.h>

namespace evaluation {
namespace {
double cpuSeconds(const rusage &usage) {
  return usage.ru_utime.tv_sec + usage.ru_stime.tv_sec +
         (usage.ru_utime.tv_usec + usage.ru_stime.tv_usec) / 1e6;
}

QByteArray number(double value) { return QByteArray::number(value, 'g', 17); }
} // namespace

std::expected<void, Failure> run(const Input &input, const Output &output, Run &result) {
  result = {};
  capture::PcapSource source(input.pcap);
  if (auto opened = source.open(); !opened)
    return std::unexpected(Failure{FailureStage::Input, opened.error()});

  QCryptographicHash hash(QCryptographicHash::Sha256);
  const auto capturePrefix = input.captureId.toUtf8().toHex() + ',';
  OutputResult written;
  detection::Settings settings{};
  const auto publish = [&](DetectorScore observation, const ScorePosition &position, std::uint64_t id,
                           std::size_t detector) {
    if (!detection::scoreHasThreshold(observation)) {
      ++result.counts.invalidScores;
      return;
    }
    const bool alert = detection::scoreTriggersAlert(observation);
    ++result.counts.scores[detector];
    result.counts.alerts[detector] += alert;
    hash.addData(capturePrefix + (detector == 0 ? "pst," : "som,") + QByteArray::number(qulonglong(id)) +
                 ',' + number(observation.output.score) + ',' + number(*observation.policy.threshold) +
                 (alert ? ",1\n" : ",0\n"));
    if (written && output.score)
      written = output.score(observation, position, id, *result.firstNs, alert);
  };
  capture::PacketReplay replay(
      input.profile,
      {
          [&](const capture::ReplayPacket &packet) {
            ++result.counts.accepted;
            result.counts.tcpPackets += packet.protocol == IPPROTO_TCP;
            if (written && output.packet)
              written = output.packet(packet, *result.firstNs);
          },
          [&](capture::ReplayPosition, capture::PacketSkip reason) {
            ++result.counts.skipped[std::to_underlying(reason)];
          },
          [&](capture::ReplayPosition packet, std::uint64_t session, const TcpObservation &score) {
            publish(tcpDetectorScore(score, settings.pstPolicy(), settings.tcpDropPorts),
                    TcpPosition{packet, session}, packet.index, 0);
          },
          [&](const capture::ReplayWindow &window, const FlowObservation &score) {
            publish(flowDetectorScore(score, settings.somPolicy()), std::cref(window), window.first.index, 1);
          },
      });
  if (const auto error = replay.error(); !error.isEmpty())
    return std::unexpected(Failure{FailureStage::Model, error});
  const auto profile = replay.profile();
  settings = profile.settings;
  if (output.ready) {
    if (auto prepared = output.ready(profile, source.linkType(), source.nanosecondPrecision()); !prepared)
      return std::unexpected(Failure{FailureStage::Output, prepared.error()});
  }

  rusage before{}, after{};
  const auto mark = std::chrono::steady_clock::now;
  if (getrusage(RUSAGE_SELF, &before) != 0)
    return std::unexpected(Failure{FailureStage::Measurement, QString::fromLocal8Bit(std::strerror(errno))});
  const auto started = mark();
  auto processed = [&]() -> std::expected<void, Failure> {
    for (;;) {
      if (output.interrupted && output.interrupted())
        return std::unexpected(Failure{FailureStage::Interrupted, QStringLiteral("Interrupted")});
      const auto record = source.next();
      if (!record)
        return std::unexpected(Failure{FailureStage::Input, record.error()});
      if (!*record)
        break;
      const auto &packet = **record;
      ++result.counts.records;
      if (!result.firstNs)
        result.firstNs = packet.timestampNs;
      if (result.lastNs && packet.timestampNs < *result.lastNs)
        return std::unexpected(Failure{
            FailureStage::Input, QStringLiteral("%1 (record %2): timestamp moved backwards (%3 < %4 ns)")
                                     .arg(input.pcap)
                                     .arg(packet.index)
                                     .arg(packet.timestampNs)
                                     .arg(*result.lastNs)});
      result.lastNs = packet.timestampNs;
      const capture::ReplayPosition position{packet.index,
                                             std::chrono::nanoseconds(packet.timestampNs - *result.firstNs)};
      if (packet.skip)
        replay.skip(position, *packet.skip);
      else
        replay.process(position, packet.ipv4());
      if (!written)
        return std::unexpected(Failure{FailureStage::Output, written.error()});
    }
    replay.finish();
    if (!written)
      return std::unexpected(Failure{FailureStage::Output, written.error()});
    return {};
  }();
  result.wallTime = mark() - started;
  result.counts.untrackedTcpOpenings = replay.untrackedTcpOpenings();
  result.scoreSha256 = hash.result().toHex();
  if (getrusage(RUSAGE_SELF, &after) != 0 && processed)
    return std::unexpected(Failure{FailureStage::Measurement, QString::fromLocal8Bit(std::strerror(errno))});
  result.cpuSeconds = cpuSeconds(after) - cpuSeconds(before);
  result.peakRssKiB = after.ru_maxrss;
  return processed;
}
OutputResult writeProfile(const QString &features, const QString &templateDirectory,
                          const QString &outputDirectory) {
  return capture::writeOfflineProfile(features, templateDirectory, outputDirectory);
}
} // namespace evaluation
