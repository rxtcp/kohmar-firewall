#include "experiments_window.h"
#include "dataset_view.h"
#include "quality_view.h"
#include "score_report.h"
#include "../../../Platform/qt/background_task.h"

#include <QComboBox>
#include <QDir>
#include <QFileInfo>
#include <QLineEdit>
#include <QStandardPaths>
#include <QTabWidget>
#include <QUuid>

namespace experiments {
namespace {
QString processError(const ProcessResult &result) {
  return result.diagnostic.isEmpty() ? QObject::tr("The tool did not produce a complete result.")
                                     : result.diagnostic.section('\n', -1);
}

DatasetManifest jobManifest(DatasetManifest manifest, const QDir &directory) {
  for (int i = 0; i < manifest.captures.size(); ++i) {
    auto entry = manifest.captures.at(i).toObject();
    if (entry.value("run").toString().isEmpty()) {
      // The CLI validates the whole manifest, including captures outside the selected subset.
      entry["run"] = directory.absoluteFilePath(QStringLiteral("unassigned-%1").arg(i));
      manifest.captures.replace(i, entry);
    }
  }
  return manifest;
}

Result<void> saveBatchInputs(const QDir &directory, const QString &profile, const DatasetManifest &manifest) {
  if (!QDir().mkpath(directory.filePath("profile")))
    return std::unexpected(QObject::tr("Cannot create %1").arg(directory.absolutePath()));
  const QDir source(profile);
  const auto models = source.entryList({"*.samples"}, QDir::Files);
  for (const auto &name : QStringList{"ads.settings"} + models) {
    QFile file(source.filePath(name));
    if (!file.copy(directory.filePath("profile/" + name)))
      return std::unexpected(file.fileName() + ": " + file.errorString());
  }
  return saveDatasetManifest(directory.filePath("experiment.json"), jobManifest(manifest, directory));
}
} // namespace

QString ExperimentsWindow::script(const QString &name) const {
  const auto path = QDir(scripts->text()).absoluteFilePath(name);
  return QFileInfo(path).isReadable() ? path : QString{};
}

void ExperimentsWindow::startBatch() {
  if (busy || batch)
    return;
  const auto selected = dataset->selectedRows();
  if (selected.empty()) {
    showStatus(tr("Check at least one capture to run."));
    return;
  }
  const auto manifest = dataset->snapshot();
  const auto first = manifest.captures.at(selected.front()).toObject().value("pcap").toString();
  const auto error = checkInputs(first, profile->text(), evaluator->text());
  if (!error.isEmpty()) {
    showStatus(error);
    return;
  }
  const auto python = QStandardPaths::findExecutable("python3");
  const auto validator = script("dataset_evaluation.py");
  if (python.isEmpty() || validator.isEmpty()) {
    showStatus(tr("Batch validation requires python3 and dataset_evaluation.py in %1").arg(scripts->text()));
    return;
  }
  const QDir root(newOutput("batch"));
  const auto source = QDir(profile->text()).absolutePath();
  batch.emplace();
  batch->captures = manifest.captures;
  batch->queued.assign(selected.begin(), selected.end());
  batch->profile = root.filePath("profile");
  batch->evaluator = QFileInfo(evaluator->text()).absoluteFilePath();
  batch->directory = root.absolutePath();
  batch->total = int(selected.size());
  for (const int row : selected)
    dataset->setRunState(row, tr("Waiting"));
  setBusy(true);
  showStatus(tr("Preparing the batch profile and manifest…"));
  BackgroundTask::startDetached(
      this, [root, source, manifest] { return saveBatchInputs(root, source, manifest); },
      [this, root, python, validator](auto saved) {
        if (batch->stop.stop_requested() || closeAfterTask || !saved || !*saved) {
          const auto reason = saved && !*saved ? saved->error() : QString{};
          endBatch(true);
          if (!reason.isEmpty())
            showStatus(reason);
          return;
        }
        launch({python,
                {validator, root.filePath("experiment.json"), "--validate-only"},
                root.filePath("validation"),
                tr("dataset validation")},
               [this](const ProcessResult &result) {
                 if (!result.success || result.cancelled || batch->stop.stop_requested() || closeAfterTask) {
                   addHistory(result.command.output,
                              result.cancelled ? tr("Cancelled") : tr("Validation failed"), result.log);
                   endBatch(true);
                   if (!result.cancelled)
                     showStatus(tr("Cannot start batch. %1").arg(processError(result)));
                   return;
                 }
                 runNextCapture();
               });
      });
}

void ExperimentsWindow::runNextCapture() {
  if (!batch)
    return;
  const bool cancelled = batch->stop.stop_requested() || closeAfterTask;
  if (batch->queued.empty() || cancelled) {
    endBatch(cancelled);
    return;
  }
  const auto row = batch->queued.front();
  batch->queued.pop_front();
  const auto entry = batch->captures.at(row).toObject();
  const auto id = entry.value("id").toString();
  const auto input = entry.value("pcap").toString();
  const auto output =
      QDir(batch->directory).filePath("capture-" + QUuid::createUuid().toString(QUuid::WithoutBraces));
  dataset->setRunState(row, tr("Running"));
  launch({batch->evaluator,
          {"score", "--pcap", input, "--capture", id, "--profile", batch->profile, "--output", output,
           "--packets"},
          output,
          id},
         [this, row](const ProcessResult &result) {
           if (!result.success) {
             finishBatchCapture(row, result, false, processError(result));
             return;
           }
           showStatus(tr("Checking %1…").arg(result.command.output));
           BackgroundTask::startDetached(
               this,
               [path = result.command.output, stop = batch->stop.get_token()] {
                 return readScoreReport(path, stop);
               },
               [this, row, result](auto report) {
                 const bool valid = report && *report && (**report).packetWarning.isEmpty();
                 auto error = !report    ? tr("Cannot validate score output.")
                              : !*report ? report->error()
                                         : (**report).packetWarning;
                 finishBatchCapture(row, result, valid, error);
               });
         });
}

void ExperimentsWindow::finishBatchCapture(int row, const ProcessResult &result, bool valid,
                                           const QString &error) {
  const auto path = result.command.output;
  if (valid) {
    ++batch->completed;
    dataset->setRunState(row, tr("Ready"), path);
    addHistory(path, tr("Complete"), result.log);
    if (result.cancelled || batch->stop.stop_requested())
      endBatch(true);
    else
      runNextCapture();
    return;
  }
  if (result.cancelled || batch->stop.stop_requested() || closeAfterTask) {
    dataset->setRunState(row, tr("Cancelled"));
    addHistory(path, QFileInfo::exists(QDir(path).filePath("run.json")) ? tr("Cancelled") : tr("Interrupted"),
               result.log);
    endBatch(true);
    return;
  }
  dataset->setRunState(row, tr("Failed"));
  addHistory(path, tr("Failed"), result.log);
  batch->failed = row;
  batch->paused = true;
  showStatus(tr("%1 / %2 complete • %3 failed • %4 • %5")
                 .arg(batch->completed)
                 .arg(batch->total)
                 .arg(result.command.label, error, path));
  setBusy(false);
}

void ExperimentsWindow::endBatch(bool cancelled) {
  const auto completed = batch->completed;
  const auto total = batch->total;
  if (cancelled)
    for (const auto row : batch->queued)
      dataset->setRunState(row, tr("Cancelled"));
  batch.reset();
  setBusy(false);
  showStatus(cancelled ? tr("Batch cancelled • %1 / %2 complete").arg(completed).arg(total)
                       : tr("Batch finished • %1 / %2 complete").arg(completed).arg(total));
}

void ExperimentsWindow::calculateMetrics() {
  if (busy)
    return;
  const auto selected = dataset->selectedRows();
  if (selected.empty()) {
    showStatus(tr("Check the captures to include in the report."));
    return;
  }
  const auto manifest = dataset->snapshot();
  const auto first = manifest.captures.at(selected.front()).toObject();
  const auto name = first.value("dataset").toString();
  const auto split = first.value("split").toString();
  const auto python = QStandardPaths::findExecutable("python3");
  const auto tool = script("dataset_evaluation.py");
  if (python.isEmpty() || tool.isEmpty()) {
    showStatus(tr("Metrics require python3 and dataset_evaluation.py in %1").arg(scripts->text()));
    return;
  }
  if (name.isEmpty() || split.isEmpty()) {
    showStatus(tr("Fill in the dataset and split for each selected capture."));
    return;
  }
  QStringList selection;
  for (const auto row : selected) {
    const auto entry = manifest.captures.at(row).toObject();
    if (entry.value("dataset") != QJsonValue(name) || entry.value("split") != QJsonValue(split)) {
      showStatus(tr("Check captures from one dataset and split to calculate metrics."));
      return;
    }
    selection << "--capture=" + entry.value("id").toString();
  }
  if (workspace->text().isEmpty()) {
    showStatus(tr("Select a results folder."));
    return;
  }

  const QDir root(newOutput("metrics"));
  setBusy(true);
  showStatus(tr("Checking the selected runs…"));
  BackgroundTask::startDetached(
      this,
      [root, manifest, selected]() -> Result<void> {
        QStringList incomplete;
        for (const auto row : selected) {
          const auto entry = manifest.captures.at(row).toObject();
          if (!completedRun(entry))
            incomplete << entry.value("id").toString() + " (" + entry.value("run").toString() + ")";
        }
        if (!incomplete.isEmpty())
          return std::unexpected(
              tr("No complete result for %1. Uncheck unavailable captures or run them first.")
                  .arg(incomplete.join(", ")));
        if (!QDir().mkpath(root.absolutePath()))
          return std::unexpected(tr("Cannot create %1").arg(root.absolutePath()));
        return saveDatasetManifest(root.filePath("experiment.json"), jobManifest(manifest, root));
      },
      [this, root, python, tool, name, split, selection](auto prepared) {
        if (closeAfterTask || !prepared || !*prepared) {
          showStatus(prepared && !*prepared ? prepared->error() : tr("Metrics preparation stopped."));
          setBusy(false);
          return;
        }
        const auto report = root.filePath("metrics.json");
        const auto details = root.filePath("details.jsonl");
        launch({python,
                QStringList{tool, root.filePath("experiment.json"), "--dataset=" + name, "--split=" + split,
                            "--report", report, "--details", details} +
                    selection,
                root.absolutePath(), tr("dataset metrics")},
               [this, report, details](const ProcessResult &result) {
                 if (!result.success || result.cancelled) {
                   showStatus(result.cancelled ? tr("Metrics cancelled • %1").arg(result.command.output)
                                               : tr("Metrics failed • %1").arg(processError(result)));
                   addHistory(result.command.output, result.cancelled ? tr("Cancelled") : tr("Failed"),
                              result.log);
                   setBusy(false);
                   return;
                 }
                 pendingMetrics = result;
                 tabs->setCurrentWidget(quality);
                 quality->open(report, details);
               });
      });
}
} // namespace experiments
