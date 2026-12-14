#ifndef ADS_EXPERIMENT_PERFORMANCE_REPORT_H
#define ADS_EXPERIMENT_PERFORMANCE_REPORT_H

#include "report_io.h"

#include <vector>

namespace experiments {
struct BenchmarkTrial {
  int number{};
  QJsonObject run;
};
struct BenchmarkSeries {
  QString directory;
  QJsonObject summary;
  QJsonObject control;
  std::vector<BenchmarkTrial> trials;
  QString verificationError;
};
Result<BenchmarkSeries> readBenchmarkSeries(const QString &path);
QStringList compareSeries(const BenchmarkSeries &left, const BenchmarkSeries &right);

struct LiveReport {
  QJsonObject header;
  std::vector<QJsonObject> phases;
  QStringList warnings;
};
Result<LiveReport> readLiveReport(const QString &path);
} // namespace experiments
#endif
