#ifndef ADS_CAPTURE_EVALUATION_H
#define ADS_CAPTURE_EVALUATION_H

#include "../Capture/packet_replay.h"
#include "../Detection/domain/detection_input.h"

#include <array>
#include <expected>
#include <variant>

namespace evaluation {
struct TcpPosition {
  capture::ReplayPosition packet;
  std::uint64_t session;
};

using ScorePosition = std::variant<TcpPosition, std::reference_wrapper<const capture::ReplayWindow>>;

struct Counts {
  std::uint64_t records = 0;
  std::uint64_t accepted = 0;
  std::uint64_t tcpPackets = 0;
  std::uint64_t untrackedTcpOpenings = 0;
  std::uint64_t invalidScores = 0;
  std::array<std::uint64_t, 4> skipped{};
  std::array<std::uint64_t, 2> scores{};
  std::array<std::uint64_t, 2> alerts{};
};

struct Run {
  Counts counts;
  std::optional<std::uint64_t> firstNs, lastNs;
  QByteArray scoreSha256;
  std::chrono::nanoseconds wallTime{};
  double cpuSeconds = 0;
  long peakRssKiB = 0;
};

struct Input {
  QString pcap;
  QString profile;
  QString captureId;
};

using OutputResult = std::expected<void, QString>;

struct Output {
  std::function<OutputResult(const capture::PacketReplay::Profile &, unsigned, bool)> ready;
  std::function<OutputResult(const capture::ReplayPacket &, std::uint64_t)> packet;
  std::function<OutputResult(const DetectorScore &, const ScorePosition &, std::uint64_t, std::uint64_t,
                             bool)>
      score;
  std::function<bool()> interrupted;
};

enum class FailureStage { Input, Model, Output, Interrupted, Measurement };

struct Failure {
  FailureStage stage;
  QString detail;
};

OutputResult writeProfile(const QString &features, const QString &templateDirectory,
                          const QString &outputDirectory);
std::expected<void, Failure> run(const Input &input, const Output &output, Run &result);
} // namespace evaluation
#endif
