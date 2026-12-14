#ifndef ADS_EXPERIMENT_DATASET_REPORT_H
#define ADS_EXPERIMENT_DATASET_REPORT_H

#include "report_io.h"

#include <QJsonArray>
#include <array>
#include <vector>

namespace experiments {
struct DatasetManifest {
  QJsonObject document;
  QJsonArray captures;
};
Result<DatasetManifest> readDatasetManifest(const QString &path);
Result<void> saveDatasetManifest(const QString &path, const DatasetManifest &manifest);
bool completedRun(const QJsonObject &capture);

struct DatasetReport {
  QJsonObject summary;
  std::vector<QJsonObject> units;
  // Each detector has all units, four confusion cells, and excluded units.
  std::array<std::array<std::vector<size_t>, 6>, 2> rows;
  QString detailsError;
  bool hasDetails{};
};
const QStringList &confusionCells();
Result<DatasetReport> readDatasetReport(const QString &path, const QString &details);
} // namespace experiments
#endif
