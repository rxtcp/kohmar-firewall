#ifndef ADS_EXPERIMENT_SCORE_REPORT_H
#define ADS_EXPERIMENT_SCORE_REPORT_H

#include "report_io.h"

#include <array>
#include <optional>
#include <vector>

namespace experiments {
enum class Detector { Pst, Som };
enum class Closure { Packet, Limit, Timeout, Eof };

QString detectorName(Detector detector);
QString closureName(Closure closure);

struct Observation {
  qint64 id{};
  qint64 first{};
  qint64 last{};
  qint64 closed{};
  qint64 fileOffset{};
  double score{};
  double threshold{};
  Closure closure{};
  bool alert{};
  Detector detector() const { return closure == Closure::Packet ? Detector::Pst : Detector::Som; }
};

struct ScoreLane {
  std::vector<int> rows;
  std::vector<int> alerts;
  double low{};
  double high{};
  double threshold{};
};

struct ScoreReport {
  QString directory;
  QString capture;
  QJsonObject manifest;
  std::optional<qint64> origin;
  qint64 duration{};
  std::vector<Observation> rows;
  std::array<ScoreLane, 2> lanes;
  std::vector<std::pair<qint64, qint64>> packetOffsets;
  bool hasPackets{};
  QString packetWarning;

  int find(Detector detector, qint64 id) const;
  Result<QString> describe(int row) const;
  Result<QString> describePackets(const std::vector<qint64> &indices) const;
};

Result<ScoreReport> readScoreReport(const QString &path, std::stop_token stop = {});
QString runDirectory(const QString &path);
} // namespace experiments
#endif
