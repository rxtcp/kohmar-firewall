#include "performance_report.h"

#include <QDir>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QSet>
#include <algorithm>
#include <cmath>
#include <limits>
#include <numeric>

namespace experiments {
namespace {
const QStringList rateKeys{"accepted_packets_per_second", "record_packets_per_second"};
const QStringList phaseNames{"normal", "overload", "recovery"};
const QStringList liveCounters{"sent",
                               "captured",
                               "processed",
                               "scores",
                               "kernel_losses",
                               "ring_skips",
                               "capture_queue_losses",
                               "score_queue_losses"};

bool complete(const QJsonObject &run, const QString &mode) {
  return run.value("format_version") == QJsonValue(1) && run.value("status") == QJsonValue("complete") &&
         run.value("mode") == QJsonValue(mode) && !run.value("score_sha256").toString().isEmpty() &&
         run.value("inputs").isObject() && run.value("counts").isObject();
}

QJsonArray profileHashes(const QJsonObject &run) {
  QJsonArray hashes;
  const auto profile = run.value("inputs").toObject().value("profile").toArray();
  for (const auto &file : profile)
    hashes.append(file.toObject().value("sha256"));
  return hashes;
}

QString inputHash(const QJsonObject &summary) {
  return summary.value("input").toObject().value("sha256").toString();
}

void compareField(QStringList &issues, const QJsonObject &left, const QJsonObject &right, const QString &key,
                  const QString &label) {
  if (left.value(key) != right.value(key))
    issues << QObject::tr("%1 differs: %2 / %3")
                  .arg(label, jsonText(left.value(key)), jsonText(right.value(key)));
}
} // namespace

Result<BenchmarkSeries> readBenchmarkSeries(const QString &path) {
  const QFileInfo supplied(path);
  const QDir root(supplied.isDir() ? supplied.absoluteFilePath() : supplied.absolutePath());
  const auto aggregatePath = supplied.isDir() ? root.filePath("series.json") : supplied.absoluteFilePath();
  const auto summary = readObject(aggregatePath);
  if (!summary)
    return std::unexpected(summary.error());
  const double trialCount = summary->value("trials").toDouble();
  if (trialCount < 1 || trialCount > std::numeric_limits<int>::max() ||
      std::floor(trialCount) != trialCount || inputHash(*summary).isEmpty() ||
      summary->value("score_sha256").toString().isEmpty() || !summary->value("counts").isObject())
    return std::unexpected(aggregatePath + ": " + QObject::tr("Invalid series identity or repeat count"));
  for (const auto &key : rateKeys) {
    const auto stats = summary->value(key).toObject();
    const auto median = stats.value("median").toDouble(-1);
    const auto minimum = stats.value("min").toDouble(-1);
    const auto maximum = stats.value("max").toDouble(-1);
    if (minimum < 0 || median < minimum || maximum < median)
      return std::unexpected(aggregatePath + ": " + QObject::tr("Invalid speed summary for %1").arg(key));
  }

  BenchmarkSeries series{root.absolutePath(), *summary, {}, {}, {}};
  const auto controlPath = root.filePath("score/run.json");
  const auto directories = root.entryList({"bench-*"}, QDir::Dirs | QDir::NoDotAndDotDot);
  if (!QFileInfo::exists(controlPath) && directories.isEmpty())
    return series;
  const auto control = readObject(controlPath);
  if (!control || !complete(*control, "score")) {
    series.verificationError =
        control ? QObject::tr("Invalid control run: %1").arg(controlPath) : control.error();
    return series;
  }
  series.control = *control;
  if (control->value("inputs").toObject().value("pcap") != summary->value("input") ||
      control->value("counts") != summary->value("counts") ||
      control->value("revision") != summary->value("revision") ||
      control->value("score_sha256") != summary->value("score_sha256"))
    series.verificationError =
        QObject::tr("Series summary differs from the control run: %1").arg(controlPath);

  QSet<int> seen;
  const QRegularExpression trialName(QStringLiteral("^bench-([1-9][0-9]*)$"));
  for (const auto &directory : directories) {
    const auto match = trialName.match(directory);
    if (!match.hasMatch())
      continue;
    bool ok = false;
    const auto number = match.captured(1).toInt(&ok);
    if (!ok || number > trialCount || seen.contains(number))
      continue;
    seen.insert(number);
    const auto file = root.filePath(directory + "/run.json");
    const auto trial = readObject(file);
    if (!trial) {
      series.verificationError = trial.error();
      continue;
    }
    series.trials.push_back({number, *trial});
    const auto counters = trial->value("counts").toObject();
    const auto losses = counters.value("losses").toObject();
    bool lost = false;
    for (auto it = losses.constBegin(); it != losses.constEnd(); ++it)
      lost |= it.value().toDouble() != 0;
    const auto stats = trial->value("benchmark").toObject();
    const bool speeds = std::all_of(rateKeys.cbegin(), rateKeys.cend(),
                                    [&](const auto &key) { return stats.value(key).toDouble(-1) >= 0; }) &&
                        stats.value("accepted_denominator") == counters.value("accepted") &&
                        stats.value("records_denominator") == counters.value("records");
    if (!complete(*trial, "bench") || stats.value("measurement").toString().isEmpty() || !speeds || lost ||
        trial->value("capture_id") != control->value("capture_id") ||
        trial->value("counts") != control->value("counts") ||
        trial->value("inputs") != control->value("inputs") ||
        trial->value("score_sha256") != control->value("score_sha256"))
      series.verificationError = QObject::tr("Repeat %1 failed the control check: %2").arg(number).arg(file);
  }
  std::sort(series.trials.begin(), series.trials.end(),
            [](const auto &a, const auto &b) { return a.number < b.number; });
  if (series.trials.size() != size_t(trialCount) && series.verificationError.isEmpty())
    series.verificationError = QObject::tr("Only %1 of %2 repeat reports are available")
                                   .arg(series.trials.size())
                                   .arg(trialCount, 0, 'f', 0);
  if (series.verificationError.isEmpty()) {
    const auto base = series.trials.front().run.value("benchmark").toObject();
    for (const auto &trial : series.trials) {
      if (trial.run.value("benchmark").toObject().value("measurement") != base.value("measurement") ||
          trial.run.value("revision") != control->value("revision")) {
        series.verificationError =
            QObject::tr("The build or measured cycle changed in repeat %1").arg(trial.number);
        break;
      }
    }
  }
  if (series.verificationError.isEmpty()) {
    for (const auto &key : rateKeys) {
      std::vector<double> values;
      values.reserve(series.trials.size());
      for (const auto &trial : series.trials)
        values.push_back(trial.run.value("benchmark").toObject().value(key).toDouble());
      std::sort(values.begin(), values.end());
      const auto middle = values.size() / 2;
      const auto median =
          values.size() % 2 ? values[middle] : std::midpoint(values[middle - 1], values[middle]);
      const auto stats = summary->value(key).toObject();
      const auto actualMedian = stats.value("median").toDouble();
      const auto tolerance = std::numeric_limits<double>::epsilon() * std::abs(median);
      if (stats.value("min").toDouble() != values.front() || stats.value("max").toDouble() != values.back() ||
          std::abs(actualMedian - median) > tolerance)
        series.verificationError = QObject::tr("The %1 aggregate differs from the repeat reports").arg(key);
    }
  }
  return series;
}

QStringList compareSeries(const BenchmarkSeries &left, const BenchmarkSeries &right) {
  QStringList issues;
  if (!left.verificationError.isEmpty() || !right.verificationError.isEmpty())
    issues << QObject::tr("At least one series failed verification.");
  if (inputHash(left.summary) != inputHash(right.summary))
    issues << QObject::tr("PCAP SHA-256 differs.");
  compareField(issues, left.summary, right.summary, "revision", QObject::tr("Revision"));
  compareField(issues, left.summary, right.summary, "conditions", QObject::tr("Conditions"));
  compareField(issues, left.summary, right.summary, "cache", QObject::tr("Cache preparation"));
  compareField(issues, left.summary, right.summary, "affinity", QObject::tr("CPU affinity"));
  compareField(issues, left.summary, right.summary, "processor", QObject::tr("Processor"));
  if (left.summary.value("counts") != right.summary.value("counts"))
    issues << QObject::tr("Record, score or loss counters differ.");
  if (left.control.isEmpty() || right.control.isEmpty() || left.trials.empty() || right.trials.empty()) {
    issues << QObject::tr("Aggregate-only data cannot verify profile, capture identity or measured cycle.");
    return issues;
  }
  if (profileHashes(left.control) != profileHashes(right.control) ||
      left.control.value("thresholds") != right.control.value("thresholds") ||
      left.control.value("parameters") != right.control.value("parameters"))
    issues << QObject::tr("Model profile differs.");
  compareField(issues, left.control, right.control, "feature_version", QObject::tr("Feature version"));
  const auto a = left.trials.front().run.value("benchmark").toObject();
  const auto b = right.trials.front().run.value("benchmark").toObject();
  compareField(issues, a, b, "measurement", QObject::tr("Measured cycle"));
  compareField(issues, a, b, "compiler", QObject::tr("Compiler"));
  compareField(issues, a, b, "build_configuration", QObject::tr("Build configuration"));
  compareField(issues, a, b, "qt", QObject::tr("Qt"));
  compareField(issues, a, b, "kernel", QObject::tr("Kernel"));
  compareField(issues, a, b, "machine", QObject::tr("Architecture"));
  if (left.control.value("capture_id") != right.control.value("capture_id")) {
    issues << QObject::tr("Capture IDs differ (%1 / %2). Score SHA-256 includes the capture ID.")
                  .arg(jsonText(left.control.value("capture_id")),
                       jsonText(right.control.value("capture_id")));
  } else if (left.summary.value("score_sha256") != right.summary.value("score_sha256")) {
    issues << QObject::tr("Score SHA-256 differs for the same capture ID.");
  }
  return issues;
}

Result<LiveReport> readLiveReport(const QString &path) {
  QFile file(path);
  if (!file.open(QIODevice::ReadOnly))
    return std::unexpected(path + ": " + file.errorString());
  LiveReport report;
  int ignored = 0;
  QSet<int> trials;
  QSet<QPair<int, int>> seen;
  while (!file.atEnd()) {
    const auto line = file.readLine().trimmed();
    if (line.isEmpty())
      continue;
    const auto first = line.indexOf('{');
    const auto last = line.lastIndexOf('}');
    const auto object = first >= 0 && last > first
                            ? QJsonDocument::fromJson(line.mid(first, last - first + 1)).object()
                            : QJsonObject{};
    if (object.contains("paced_windows") && object.contains("automatic_reaction")) {
      report.header = object;
      continue;
    }
    const auto phase = phaseNames.indexOf(object.value("profile").toString());
    const auto trial = object.value("trial").toInt();
    if (phase < 0 || trial < 1 || (!object.contains("latency_boundary") && !object.contains("processed"))) {
      ++ignored;
      continue;
    }
    const auto key = qMakePair(trial, int(phase));
    if (seen.contains(key)) {
      report.warnings << QObject::tr("Duplicate phase %1 in repeat %2").arg(phaseNames.at(phase)).arg(trial);
      continue;
    }
    seen.insert(key);
    trials.insert(trial);
    QStringList missing;
    for (const auto &counter : liveCounters)
      if (!object.value(counter).isDouble())
        missing << counter;
    const auto latency = object.value("delivery_latency").toObject();
    if (!latency.value("events").isDouble())
      missing << QObject::tr("latency sample count");
    if (object.value("latency_boundary").toString().isEmpty())
      missing << QObject::tr("latency boundary");
    if (latency.value("events").toDouble() > 0) {
      for (const auto *key : {"median_ns", "p95_ns", "p99_ns"})
        if (!latency.value(key).isDouble())
          missing << key;
    }
    if (!missing.isEmpty())
      report.warnings << QObject::tr("Repeat %1, %2 is missing %3")
                             .arg(trial)
                             .arg(phaseNames.at(phase), missing.join(", "));
    report.phases.push_back(object);
  }
  if (file.error() != QFileDevice::NoError)
    return std::unexpected(path + ": " + file.errorString());
  if (report.phases.empty())
    return std::unexpected(QObject::tr("No application capture phases found in %1").arg(path));
  if (report.header.isEmpty())
    report.warnings << QObject::tr("Stand configuration header is missing.");
  if (ignored)
    report.warnings << QObject::tr("Skipped %1 unrelated or unreadable lines.").arg(ignored);
  for (const auto trial : trials)
    for (int phase = 0; phase < phaseNames.size(); ++phase)
      if (!seen.contains(qMakePair(trial, phase)))
        report.warnings << QObject::tr("Repeat %1 is missing %2.").arg(trial).arg(phaseNames.at(phase));
  std::sort(report.phases.begin(), report.phases.end(), [](const auto &a, const auto &b) {
    return std::pair(a.value("trial").toInt(), phaseNames.indexOf(a.value("profile").toString())) <
           std::pair(b.value("trial").toInt(), phaseNames.indexOf(b.value("profile").toString()));
  });
  return report;
}
} // namespace experiments
