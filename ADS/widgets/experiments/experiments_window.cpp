#include "experiments_window.h"
#include "dataset_view.h"
#include "path_dialog.h"
#include "performance_view.h"
#include "quality_view.h"
#include "score_view.h"

#include <QCloseEvent>
#include <QComboBox>
#include <QCoreApplication>
#include <QDateTime>
#include <QDesktopServices>
#include <QDir>
#include <QFileInfo>
#include <QFormLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QMimeData>
#include <QPlainTextEdit>
#include <QProgressBar>
#include <QPushButton>
#include <QStandardPaths>
#include <QTabWidget>
#include <QUrl>
#include <QUuid>
#include <QVBoxLayout>

#ifndef ADS_INSTALLED_DATA
#define ADS_INSTALLED_DATA "../share/kohmar-firewall"
#endif

namespace experiments {
namespace {
QLineEdit *pathInput(QFormLayout *form, const QString &label, const QString &object, const QString &value,
                     bool directory, QWidget *parent) {
  auto *line = new QLineEdit(value, parent);
  line->setObjectName(object);
  auto *name = new QLabel(label, parent);
  name->setBuddy(line);
  auto *row = new QHBoxLayout;
  row->addWidget(line, 1);
  auto *browse = new QPushButton(QObject::tr("Browse…"), parent);
  browse->setAccessibleName(QObject::tr("Browse for %1").arg(label.simplified().remove('&')));
  row->addWidget(browse);
  form->addRow(name, row);
  QObject::connect(browse, &QPushButton::clicked, parent, [line, parent, directory, label] {
    const auto title = QString(label).remove('&');
    const auto mode = directory ? QFileDialog::Directory : QFileDialog::ExistingFile;
    const auto path = choosePath(parent, title, line->text(), mode);
    if (!path.isEmpty())
      line->setText(path);
  });
  return line;
}

QString defaultProfile(const QDir &binary) {
  const auto local = binary.absoluteFilePath("ads-data");
  if (QFileInfo::exists(QDir(local).filePath("ads.settings")))
    return local;
  return QDir::cleanPath(binary.absoluteFilePath(QStringLiteral(ADS_INSTALLED_DATA)));
}

QString defaultEvaluator(const QDir &binary) {
  const auto local = binary.absoluteFilePath("ads_eval");
  if (QFileInfo(local).isExecutable())
    return local;
  const auto installed = QStandardPaths::findExecutable("ads_eval");
  return installed.isEmpty() ? local : installed;
}

QString shortDiagnostic(const ProcessResult &result) {
  const auto diagnostic = result.diagnostic.section('\n', -1);
  return diagnostic.isEmpty() ? QObject::tr("The process exited before producing a complete report.")
                              : diagnostic;
}
} // namespace

ExperimentsWindow::ExperimentsWindow(QWidget *parent) : QWidget(parent, Qt::Window) {
  setWindowTitle(tr("ADS — Experiments"));
  setObjectName("experimentsWindow");
  setAcceptDrops(true);
  resize(1050, 850);
  const QDir binary(QCoreApplication::applicationDirPath());
  auto *layout = new QVBoxLayout(this);
  auto *configuration = new QFormLayout;
  pcap = pathInput(configuration, tr("&PCAP"), "experimentPcap", {}, false, this);
  fileInfo = new QLabel(this);
  fileInfo->setTextFormat(Qt::PlainText);
  fileInfo->setWordWrap(true);
  configuration->addRow({}, fileInfo);
  profile = pathInput(configuration, tr("Pro&file"), "experimentProfile", defaultProfile(binary), true, this);
  evaluator =
      pathInput(configuration, tr("ads_e&val"), "experimentEvaluator", defaultEvaluator(binary), false, this);
  workspace = pathInput(
      configuration, tr("Results &folder"), "experimentWorkspace",
      QDir(QStandardPaths::writableLocation(QStandardPaths::DocumentsLocation)).filePath("ADS experiments"),
      true, this);
  const auto localTools = binary.absoluteFilePath("ads-tools");
  const auto installedTools =
      QDir(binary.absoluteFilePath(QStringLiteral(ADS_INSTALLED_DATA))).absoluteFilePath("tools");
  scripts = pathInput(configuration, tr("Evaluation &scripts"), "experimentScripts",
                      QFileInfo(localTools).isDir() ? localTools : installedTools, true, this);
  layout->addLayout(configuration);
  connect(pcap, &QLineEdit::textChanged, this, [this] { updatePcap(); });

  tabs = new QTabWidget(this);
  auto *captureTab = new QWidget(tabs);
  auto *captureLayout = new QVBoxLayout(captureTab);
  auto *actions = new QHBoxLayout;
  start = new QPushButton(tr("&Run PCAP"), captureTab);
  start->setObjectName("runPcap");
  actions->addWidget(start);
  auto *profileName = new QLabel(captureTab);
  profileName->setTextFormat(Qt::PlainText);
  profileName->setToolTip(profile->text());
  const auto displayProfile = [profileName](const QString &path) {
    profileName->setText(QObject::tr("Profile: %1").arg(QDir(path).dirName()));
    profileName->setToolTip(path);
  };
  displayProfile(profile->text());
  connect(profile, &QLineEdit::textChanged, profileName, displayProfile);
  actions->addWidget(profileName);
  auto *openFile = new QPushButton(tr("&Open results…"), captureTab);
  actions->addWidget(openFile);
  auto *openFolder = new QPushButton(tr("Open run &folder…"), captureTab);
  actions->addWidget(openFolder);
  actions->addStretch();
  captureLayout->addLayout(actions);
  scores = new ScoreView(captureTab);
  captureLayout->addWidget(scores, 1);
  tabs->addTab(captureTab, tr("One PCAP"));
  dataset = new DatasetView(tabs);
  tabs->addTab(dataset, tr("Dataset"));
  quality = new QualityView(tabs);
  tabs->addTab(quality, tr("Quality"));
  performance = new PerformanceView(tabs);
  tabs->addTab(performance, tr("Performance"));
  connect(performance, &PerformanceView::benchmarkRequested, this, &ExperimentsWindow::startBenchmark);
  connect(performance, &PerformanceView::seriesOpened, this,
          [this](const QString &, bool ok, const QString &error) {
            if (!pendingBenchmark)
              return;
            const auto result = std::exchange(pendingBenchmark, std::nullopt);
            addHistory(result->command.output, ok ? tr("Benchmark complete") : tr("Benchmark failed"),
                       result->log);
            showStatus(ok ? tr("Benchmark complete • %1").arg(result->command.output) : error);
            setBusy(false);
          });
  connect(dataset, &DatasetView::runRequested, this, [this](const QString &path) { openRun(path); });
  connect(dataset, &DatasetView::batchRequested, this, &ExperimentsWindow::startBatch);
  connect(dataset, &DatasetView::metricsRequested, this, &ExperimentsWindow::calculateMetrics);
  connect(dataset, &DatasetView::retryRequested, this, [this] {
    if (!busy && batch && batch->failed) {
      batch->queued.push_front(*batch->failed);
      batch->failed.reset();
      batch->paused = false;
      runNextCapture();
    }
  });
  connect(dataset, &DatasetView::continueRequested, this, [this] {
    if (!busy && batch) {
      batch->failed.reset();
      batch->paused = false;
      runNextCapture();
    }
  });
  connect(dataset, &DatasetView::discardRequested, this, [this] {
    if (!busy && batch)
      endBatch(true);
  });
  connect(quality, &QualityView::linkedRun, this, &ExperimentsWindow::openRun);
  connect(quality, &QualityView::opened, this, [this](bool ok, const QString &error) {
    if (!pendingMetrics)
      return;
    const auto result = std::exchange(pendingMetrics, std::nullopt);
    addHistory(result->command.output, ok ? tr("Metrics complete") : tr("Metrics failed"), result->log);
    showStatus(ok ? tr("Metrics complete • %1").arg(result->command.output) : error);
    setBusy(false);
  });
  layout->addWidget(tabs, 1);

  status = new QLabel(tr("Ready"), this);
  status->setObjectName("experimentStatus");
  status->setTextFormat(Qt::PlainText);
  status->setWordWrap(true);
  status->setTextInteractionFlags(Qt::TextSelectableByMouse);
  auto *progressRow = new QHBoxLayout;
  progressRow->addWidget(status, 1);
  progress = new QProgressBar(this);
  progress->setRange(0, 0);
  progress->setAccessibleName(tr("Task activity"));
  progress->hide();
  progressRow->addWidget(progress);
  cancelButton = new QPushButton(tr("&Cancel"), this);
  cancelButton->setObjectName("cancelExperiment");
  cancelButton->setEnabled(false);
  progressRow->addWidget(cancelButton);
  layout->addLayout(progressRow);

  auto *runRow = new QHBoxLayout;
  history = new QComboBox(this);
  history->setObjectName("runHistory");
  history->setAccessibleName(tr("Run history"));
  history->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
  history->setMinimumContentsLength(30);
  runRow->addWidget(history, 1);
  auto *openHistory = new QPushButton(tr("View run"), this);
  runRow->addWidget(openHistory);
  auto *openLog = new QPushButton(tr("Open log"), this);
  runRow->addWidget(openLog);
  auto *showOutput = new QPushButton(tr("Show output folder"), this);
  runRow->addWidget(showOutput);
  auto *expand = new QPushButton(tr("Diagnostics"), this);
  expand->setCheckable(true);
  runRow->addWidget(expand);
  layout->addLayout(runRow);
  diagnostics = new QPlainTextEdit(this);
  diagnostics->setObjectName("experimentDiagnostics");
  diagnostics->setReadOnly(true);
  diagnostics->setMaximumHeight(155);
  diagnostics->hide();
  layout->addWidget(diagnostics);
  connect(expand, &QPushButton::toggled, diagnostics, &QWidget::setVisible);
  connect(openFile, &QPushButton::clicked, this, [this] {
    const auto path = choosePath(this, tr("Open run.json"), workspace->text(), QFileDialog::ExistingFile,
                                 tr("Run manifest (run.json);;All files (*)"));
    if (!path.isEmpty())
      openRun(path);
  });
  connect(openFolder, &QPushButton::clicked, this, [this] {
    const auto path = choosePath(this, tr("Open run directory"), workspace->text(), QFileDialog::Directory);
    if (!path.isEmpty())
      openRun(path);
  });
  connect(openHistory, &QPushButton::clicked, this, [this] {
    if (busy || history->currentIndex() < 0)
      return;
    const auto path = history->currentData().toString();
    const QDir output(path);
    if (output.exists("series.json")) {
      tabs->setCurrentWidget(performance);
      performance->openSeries(path);
    } else if (output.exists("metrics.json")) {
      tabs->setCurrentWidget(quality);
      quality->open(output.filePath("metrics.json"), output.filePath("details.jsonl"));
    } else {
      openRun(path);
    }
  });
  connect(openLog, &QPushButton::clicked, this, [this] {
    const auto path = history->currentData(Qt::UserRole + 1).toString();
    if (path.isEmpty() || !QDesktopServices::openUrl(QUrl::fromLocalFile(path)))
      showStatus(tr("Cannot open launch log %1").arg(path));
  });
  connect(showOutput, &QPushButton::clicked, this, [this] {
    const QFileInfo output(history->currentData().toString());
    if (!output.filePath().isEmpty()) {
      const auto directory = output.isDir() ? output.absoluteFilePath() : output.absolutePath();
      if (!QDesktopServices::openUrl(QUrl::fromLocalFile(directory)))
        showStatus(tr("Cannot open %1").arg(directory));
    }
  });
  connect(start, &QPushButton::clicked, this, &ExperimentsWindow::startScore);
  connect(cancelButton, &QPushButton::clicked, this, &ExperimentsWindow::cancelTask);
  connect(&process, &ExperimentProcess::statusChanged, this, [this] {
    if (process.running()) {
      const auto counts = batch && !batch->paused
                              ? tr("%1 / %2 complete • ").arg(batch->completed).arg(batch->total)
                              : QString{};
      showStatus(counts + process.status());
      cancelButton->setEnabled(true);
    }
  });
  connect(&process, &ExperimentProcess::finished, this, [this](const ProcessResult &result) {
    auto complete = std::move(onFinished);
    diagnostics->setPlainText(result.diagnostic);
    cancelButton->setEnabled(busy && batch && !batch->paused);
    complete(result);
  });
  connect(scores, &ScoreView::opened, this, [this](const QString &directory, bool complete) {
    if (pendingScore && pendingScore->command.output == directory) {
      const auto result = std::exchange(pendingScore, std::nullopt);
      const auto state = complete ? tr("Complete") : tr("Incomplete or damaged");
      addHistory(directory, state, result->log);
      showStatus(tr("%1 • %2").arg(state, directory));
      setBusy(false);
    }
  });
  pcap->setFocus();
}

void ExperimentsWindow::closeEvent(QCloseEvent *event) {
  if (!process.running() && !busy) {
    event->accept();
    if (std::exchange(closeAfterTask, false))
      emit closedAfterTask();
    return;
  }
  event->ignore();
  if (!closeAfterTask &&
      QMessageBox::question(this, tr("Close experiments"),
                            tr("Cancel the active task and close after it stops?"),
                            QMessageBox::Yes | QMessageBox::No, QMessageBox::No) == QMessageBox::Yes) {
    closeAfterTask = true;
    if (pendingScore) {
      scores->showFailure(tr("Indexing cancelled."));
      addHistory(pendingScore->command.output, tr("Indexing cancelled"), pendingScore->log);
      pendingScore.reset();
      setBusy(false);
    } else {
      cancelTask();
    }
  }
}

void ExperimentsWindow::dragEnterEvent(QDragEnterEvent *event) {
  const auto urls = event->mimeData()->urls();
  if (urls.size() == 1 && urls.first().isLocalFile() && QFileInfo(urls.first().toLocalFile()).isFile())
    event->acceptProposedAction();
}

void ExperimentsWindow::dropEvent(QDropEvent *event) {
  const auto urls = event->mimeData()->urls();
  if (urls.size() != 1 || !urls.first().isLocalFile() || !QFileInfo(urls.first().toLocalFile()).isFile())
    return;
  pcap->setText(urls.first().toLocalFile());
  tabs->setCurrentIndex(0);
  event->acceptProposedAction();
}

void ExperimentsWindow::updatePcap() {
  if (pcap->text().isEmpty()) {
    fileInfo->clear();
    return;
  }
  const QFileInfo file(pcap->text());
  fileInfo->setText(
      file.isFile()
          ? tr("%1 • %2 bytes\n%3").arg(file.fileName()).arg(file.size()).arg(file.absoluteFilePath())
          : tr("PCAP is unavailable: %1").arg(file.absoluteFilePath()));
}

void ExperimentsWindow::showStatus(const QString &text) { status->setText(text); }

void ExperimentsWindow::setBusy(bool value) {
  busy = value;
  start->setEnabled(!busy);
  cancelButton->setEnabled(busy && (process.running() || (batch && !batch->paused)));
  dataset->setActivity(busy, batch && batch->paused);
  quality->setImportEnabled(!busy);
  performance->setActivity(busy);
  progress->setVisible(busy);
  if (!busy && closeAfterTask)
    QTimer::singleShot(0, this, &QWidget::close);
}

void ExperimentsWindow::cancelTask() {
  if (busy && batch && !batch->paused) {
    batch->stop.request_stop();
    if (!process.running())
      showStatus(tr("Cancelling batch…"));
  }
  process.cancel();
}

void ExperimentsWindow::launch(Command command, std::function<void(const ProcessResult &)> complete) {
  setBusy(true);
  onFinished = std::move(complete);
  process.start(std::move(command));
}

void ExperimentsWindow::addHistory(const QString &path, const QString &state, const QString &log) {
  history->addItem(tr("%1 • %2").arg(state, QDir(path).dirName()), path);
  const int row = history->count() - 1;
  history->setItemData(row, log, Qt::UserRole + 1);
  history->setItemData(row, path, Qt::ToolTipRole);
  history->setCurrentIndex(row);
}

QString ExperimentsWindow::checkInputs(const QString &input, const QString &models,
                                       const QString &program) const {
  const QFileInfo tool(program);
  if (!tool.isFile() || !tool.isExecutable())
    return tr("ads_eval is unavailable. Select its executable: %1").arg(program);
  const QFileInfo pcapFile(input);
  if (!pcapFile.isFile() || !pcapFile.isReadable())
    return tr("Select a readable PCAP file: %1").arg(input);
  if (models.isEmpty() || !QFileInfo(models).isDir() || !QFileInfo(models).isReadable())
    return tr("Select a readable profile directory: %1").arg(models);
  if (workspace->text().isEmpty() || !QDir().mkpath(workspace->text()))
    return tr("Cannot create the results folder: %1").arg(workspace->text());
  return {};
}

QString ExperimentsWindow::newOutput(const QString &name) const {
  return QDir(workspace->text())
      .absoluteFilePath(QDateTime::currentDateTimeUtc().toString("yyyyMMdd-HHmmss-") + name + '-' +
                        QUuid::createUuid().toString(QUuid::WithoutBraces));
}

void ExperimentsWindow::startScore() {
  if (busy)
    return;
  const auto error = checkInputs(pcap->text(), profile->text(), evaluator->text());
  if (!error.isEmpty()) {
    showStatus(error);
    return;
  }
  const auto input = QFileInfo(pcap->text());
  const auto output = newOutput("score");
  const auto capture = input.completeBaseName() + '-' + QUuid::createUuid().toString(QUuid::WithoutBraces);
  launch({QFileInfo(evaluator->text()).absoluteFilePath(),
          {"score", "--pcap", input.absoluteFilePath(), "--capture", capture, "--profile",
           QDir(profile->text()).absolutePath(), "--output", output, "--packets"},
          output,
          input.fileName()},
         [this](const ProcessResult &result) { finishScore(result); });
}

void ExperimentsWindow::openRun(const QString &path, QString detector, std::vector<qint64> observations,
                                std::vector<qint64> packets) {
  if (busy && !pendingScore) {
    showStatus(tr("Wait for the active task to finish."));
    return;
  }
  if (pendingScore && runDirectory(path) != pendingScore->command.output)
    return;
  tabs->setCurrentIndex(0);
  scores->open(path, std::move(detector), std::move(observations), std::move(packets));
}

void ExperimentsWindow::finishScore(const ProcessResult &result) {
  const auto &path = result.command.output;
  if (result.success) {
    pendingScore = result;
    showStatus(tr("Validating results in %1…").arg(path));
    openRun(path);
    return;
  }
  const auto manifest = readObject(QDir(path).filePath("run.json"));
  const auto state = result.cancelled ? (manifest && manifest->value("status") == QJsonValue("interrupted")
                                             ? tr("Cancelled")
                                             : tr("Interrupted"))
                                      : tr("Failed");
  addHistory(path, state, result.log);
  showStatus(tr("%1 • %2 • %3").arg(state, path, shortDiagnostic(result)));
  setBusy(false);
}

void ExperimentsWindow::startBenchmark(int repeats, const QString &conditions) {
  if (busy)
    return;
  const auto error = checkInputs(pcap->text(), profile->text(), evaluator->text());
  if (!error.isEmpty()) {
    showStatus(error);
    return;
  }
  const auto python = QStandardPaths::findExecutable("python3");
  const auto tool = script("benchmark_pcap.py");
  if (python.isEmpty() || tool.isEmpty()) {
    showStatus(tr("The benchmark requires python3 and benchmark_pcap.py in %1").arg(scripts->text()));
    return;
  }
  const QFileInfo input(pcap->text());
  const auto output = newOutput("benchmark");
  const auto capture = input.completeBaseName().isEmpty() ? input.fileName() : input.completeBaseName();
  launch({python,
          {tool, "--ads-eval", QFileInfo(evaluator->text()).absoluteFilePath(), "--pcap",
           input.absoluteFilePath(), "--profile", QDir(profile->text()).absolutePath(), "--capture", capture,
           "--output", output, "--repeat", QString::number(repeats), "--conditions=" + conditions},
          output,
          input.fileName()},
         [this](const ProcessResult &result) {
           const auto path = result.command.output;
           if (!result.success || result.cancelled) {
             const auto state = result.cancelled ? tr("Benchmark cancelled") : tr("Benchmark failed");
             addHistory(path, state, result.log);
             showStatus(tr("%1 • %2 • %3").arg(state, path, shortDiagnostic(result)));
             setBusy(false);
             return;
           }
           pendingBenchmark = result;
           performance->openSeries(path);
         });
}
} // namespace experiments
