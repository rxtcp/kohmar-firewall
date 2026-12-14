#include "dataset_report.h"

#include <QDir>
#include <QFileInfo>
#include <QSet>

namespace experiments {
namespace {
const QStringList pathFields{"pcap", "run", "zeek"};

QJsonObject rebase(QJsonObject entry, const QDir &base, bool relative) {
  for (const auto &field : pathFields) {
    const auto path = entry.value(field).toString();
    if (!path.isEmpty())
      entry[field] = relative ? base.relativeFilePath(path) : QDir::cleanPath(base.absoluteFilePath(path));
  }
  return entry;
}
} // namespace

Result<DatasetManifest> readDatasetManifest(const QString &path) {
  const auto json = readObject(path);
  if (!json)
    return std::unexpected(json.error());
  if (json->value("format_version") != QJsonValue(1) || !json->value("captures").isArray())
    return std::unexpected(path + ": " +
                           QObject::tr("Expected a version 1 experiment with a captures array"));
  DatasetManifest manifest{*json, {}};
  const auto entries = json->value("captures").toArray();
  for (const auto &entry : entries) {
    if (!entry.isObject())
      return std::unexpected(path + ": " + QObject::tr("Expected a capture object"));
    manifest.captures.append(rebase(entry.toObject(), QFileInfo(path).absoluteDir(), false));
  }
  return manifest;
}

Result<void> saveDatasetManifest(const QString &path, const DatasetManifest &manifest) {
  auto document = manifest.document;
  document["format_version"] = 1;
  QJsonArray captures;
  for (const auto &entry : manifest.captures)
    captures.append(rebase(entry.toObject(), QFileInfo(path).absoluteDir(), true));
  document["captures"] = captures;
  return writeObject(path, document);
}

bool completedRun(const QJsonObject &capture) {
  const auto path = capture.value("run").toString();
  if (path.isEmpty())
    return false;
  const auto run = readObject(QDir(path).filePath("run.json"));
  return run && run->value("format_version") == QJsonValue(1) &&
         run->value("status") == QJsonValue("complete") && run->value("mode") == QJsonValue("score") &&
         run->value("capture_id") == capture.value("id") && QDir(path).exists("scores.jsonl");
}

const QStringList &confusionCells() {
  static const QStringList cells{"TP", "FP", "FN", "TN"};
  return cells;
}

Result<DatasetReport> readDatasetReport(const QString &path, const QString &details) {
  auto aggregate = readObject(path);
  if (!aggregate)
    return std::unexpected(aggregate.error());
  const auto detectors = aggregate->value("detectors").toObject();
  const QStringList names{"pst", "som"};
  const auto &cells = confusionCells();
  for (const auto &name : names) {
    const auto detector = detectors.value(name).toObject();
    const auto matrix = detector.value("confusion").toObject();
    if (detector.value("unit").toString().isEmpty() || !detector.value("threshold").isDouble())
      return std::unexpected(path + ": " + QObject::tr("Invalid detector metrics"));
    for (const auto &cell : cells)
      if (!matrix.value(cell).isDouble() || matrix.value(cell).toDouble() < 0)
        return std::unexpected(path + ": " + QObject::tr("Invalid confusion matrix"));
  }
  DatasetReport report;
  report.summary = std::move(*aggregate);
  if (details.isEmpty() || !QFileInfo::exists(details)) {
    report.detailsError = QObject::tr("Aggregate report. The observation details file is unavailable.");
    return report;
  }

  QSet<QString> captures;
  const auto entries = report.summary.value("captures").toArray();
  for (const auto &entry : entries)
    captures.insert(entry.toObject().value("id").toString());
  QHash<QString, qint64> counts;
  bool header = false;
  auto loaded = readLines(details, {}, [&](const QJsonObject &row, qint64) {
    if (!header) {
      header = row.value("type") == QJsonValue("header") && row.value("format_version") == QJsonValue(1);
      return header;
    }
    const auto detector = row.value("detector").toString();
    const auto kind = names.indexOf(detector);
    if (kind < 0 || !row.value("eligible").isBool() || !row.value("scored").isBool())
      return false;
    const auto unit = row.value("unit_type").toString();
    if (unit == "scenario") {
      const auto parts = row.value("captures").toArray();
      if (parts.isEmpty())
        return false;
      for (const auto &part : parts)
        if (!captures.contains(part.toString()))
          return false;
    } else if ((unit != "flow" && unit != "window" && unit != "packet") ||
               !captures.contains(row.value("capture_id").toString())) {
      return false;
    }
    auto &view = report.rows[kind];
    auto group = view.size() - 1;
    if (row.value("eligible").toBool()) {
      if (!row.value("actual").isBool() || !row.value("predicted").isBool())
        return false;
      const auto cell = row.value("cell").toString();
      const bool actual = row.value("actual").toBool();
      const bool predicted = row.value("predicted").toBool();
      const QString expected = QString(actual == predicted ? 'T' : 'F') + (predicted ? 'P' : 'N');
      if (cell != expected)
        return false;
      group = size_t(cells.indexOf(cell) + 1);
      ++counts[detector + cell];
      if (row.value("scored").toBool())
        ++counts[detector + "scored"];
    }
    view[0].push_back(report.units.size());
    view[group].push_back(report.units.size());
    report.units.push_back(row);
    return true;
  });
  report.hasDetails = header && loaded.has_value();
  if (!loaded)
    report.detailsError = loaded.error();
  for (const auto &name : names) {
    const auto metric = detectors.value(name).toObject();
    for (const auto &cell : cells)
      report.hasDetails &=
          counts.value(name + cell) == metric.value("confusion").toObject().value(cell).toDouble();
    report.hasDetails &= counts.value(name + "scored") == metric.value("scored").toDouble();
  }
  if (!report.hasDetails) {
    report.units.clear();
    report.rows = {};
    if (report.detailsError.isEmpty())
      report.detailsError = QObject::tr("Details do not match the aggregate report: %1").arg(details);
  }
  return report;
}
} // namespace experiments
