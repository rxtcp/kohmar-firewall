#include "performance_view.h"
#include "path_dialog.h"
#include "../../../Platform/qt/background_task.h"

#include <QComboBox>
#include <QFormLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPainter>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSpinBox>
#include <QSplitter>
#include <QTabWidget>
#include <QTableWidget>
#include <QVBoxLayout>
#include <algorithm>

namespace experiments {
namespace {
QString rateKey(int denominator) {
  return denominator == 0 ? QStringLiteral("accepted_packets_per_second")
                          : QStringLiteral("record_packets_per_second");
}

QString speedSummary(const QJsonObject &series, const QString &key) {
  const auto rates = series.value(key).toObject();
  return QObject::tr("Median %1 pps • Range %2–%3 pps")
      .arg(jsonText(rates.value("median")), jsonText(rates.value("min")), jsonText(rates.value("max")));
}

QPlainTextEdit *readout(QWidget *parent, const QString &name, const QString &label) {
  auto *text = new QPlainTextEdit(parent);
  text->setObjectName(name);
  text->setAccessibleName(label);
  text->setReadOnly(true);
  return text;
}

void setupTable(QTableWidget *table, const QStringList &headings) {
  table->setColumnCount(headings.size());
  table->setHorizontalHeaderLabels(headings);
  table->setSelectionBehavior(QAbstractItemView::SelectRows);
  table->setSelectionMode(QAbstractItemView::SingleSelection);
  table->setEditTriggers(QAbstractItemView::NoEditTriggers);
  table->horizontalHeader()->setStretchLastSection(true);
}
} // namespace

class RatePlot final : public QWidget {
public:
  explicit RatePlot(QWidget *parent) : QWidget(parent) {
    setMinimumHeight(145);
    setAccessibleName(tr("Throughput for each repeat. Exact values are in the repeat table."));
  }

  void showRates(const std::vector<BenchmarkTrial> &trials, const QJsonObject &summary, const QString &key) {
    rates.clear();
    median = summary.value(key).toObject().value("median").toDouble();
    maximum = summary.value(key).toObject().value("max").toDouble();
    for (const auto &trial : trials) {
      const auto rate = trial.run.value("benchmark").toObject().value(key).toDouble(-1);
      rates.emplace_back(trial.number, rate);
      maximum = std::max(maximum, rate);
    }
    update();
  }

protected:
  void paintEvent(QPaintEvent *) override {
    QPainter painter(this);
    painter.fillRect(rect(), palette().base());
    painter.setPen(palette().text().color());
    if (rates.empty()) {
      painter.drawText(rect(), Qt::AlignCenter, tr("No per-repeat measurements"));
      return;
    }
    const QRect chart = rect().adjusted(66, 14, -20, -25);
    const auto y = [&](double value) {
      return chart.bottom() - qRound(value / std::max(1.0, maximum) * chart.height());
    };
    painter.drawLine(chart.bottomLeft(), chart.bottomRight());
    painter.drawLine(chart.bottomLeft(), chart.topLeft());
    painter.drawText(5, chart.top() + 1, QString::number(maximum, 'g', 4));
    painter.drawText(5, chart.bottom(), "0 pps");
    painter.setPen(QPen(palette().mid().color(), 1, Qt::DashLine));
    painter.drawLine(chart.left(), y(median), chart.right(), y(median));
    const auto slot = double(chart.width()) / double(rates.size());
    for (size_t i = 0; i < rates.size(); ++i) {
      const auto [number, rate] = rates[i];
      if (rate < 0)
        continue;
      const int x = chart.left() + qRound((double(i) + 0.5) * slot);
      painter.setPen(QPen(palette().link().color(), 3));
      painter.drawPoint(QPoint(x, y(rate)));
      if (slot > 20) {
        painter.setPen(palette().text().color());
        painter.drawText(x - 16, chart.bottom() + 3, 32, 18, Qt::AlignHCenter, QString::number(number));
      }
    }
  }

private:
  std::vector<std::pair<int, double>> rates;
  double median{};
  double maximum{};
};

PerformanceView::PerformanceView(QWidget *parent) : QWidget(parent) {
  auto *layout = new QVBoxLayout(this);
  auto *pages = new QTabWidget(this);
  layout->addWidget(pages);
  auto *offline = new QWidget(pages);
  auto *fileLayout = new QVBoxLayout(offline);
  auto *form = new QFormLayout;
  auto *repeats = new QSpinBox(offline);
  repeats->setObjectName("benchmarkRepeats");
  repeats->setRange(2, 999);
  repeats->setValue(5);
  form->addRow(tr("&Repeats"), repeats);
  auto *conditions = new QLineEdit(offline);
  conditions->setObjectName("benchmarkConditions");
  form->addRow(tr("&Conditions"), conditions);
  fileLayout->addLayout(form);

  auto *actions = new QHBoxLayout;
  run = new QPushButton(tr("&Measure speed"), offline);
  run->setObjectName("runBenchmark");
  importSeries = new QPushButton(tr("Open &series…"), offline);
  compare = new QPushButton(tr("Compare with series…"), offline);
  denominator = new QComboBox(offline);
  denominator->setAccessibleName(tr("Speed denominator"));
  denominator->addItems({tr("Accepted records/s"), tr("Read records/s")});
  for (auto *button : {run, importSeries, compare})
    actions->addWidget(button);
  actions->addWidget(denominator);
  fileLayout->addLayout(actions);
  compare->setEnabled(false);
  connect(run, &QPushButton::clicked, this,
          [this, repeats, conditions] { emit benchmarkRequested(repeats->value(), conditions->text()); });
  const auto chooseSeries = [this](bool comparison) {
    const auto path = choosePath(this, tr("Open series.json"), {}, QFileDialog::ExistingFile,
                                 tr("Benchmark summary (series.json);;JSON files (*.json)"));
    if (!path.isEmpty())
      openSeries(path, comparison);
  };
  connect(importSeries, &QPushButton::clicked, this, [chooseSeries] { chooseSeries(false); });
  connect(compare, &QPushButton::clicked, this, [chooseSeries] { chooseSeries(true); });
  connect(denominator, qOverload<int>(&QComboBox::currentIndexChanged), this, [this] { showSeries(); });

  seriesStatus = new QLabel(tr("Choose a PCAP and profile above, or open a series."), offline);
  seriesStatus->setObjectName("performanceStatus");
  seriesStatus->setTextFormat(Qt::PlainText);
  seriesStatus->setWordWrap(true);
  fileLayout->addWidget(seriesStatus);
  plot = new RatePlot(offline);
  fileLayout->addWidget(plot);
  auto *split = new QSplitter(Qt::Vertical, offline);
  seriesDetails = readout(split, "seriesDetails", tr("Series summary and comparison"));
  split->addWidget(seriesDetails);
  repeatTable = new QTableWidget(split);
  repeatTable->setObjectName("benchmarkTrials");
  setupTable(repeatTable, {tr("Repeat"), tr("Packets/s"), tr("Denominator"), tr("Wall ns"), tr("CPU s"),
                           tr("Peak RSS KiB")});
  split->addWidget(repeatTable);
  trialDetails = readout(split, "benchmarkTrialDetails", tr("Selected repeat details"));
  split->addWidget(trialDetails);
  fileLayout->addWidget(split, 1);
  connect(repeatTable, &QTableWidget::currentCellChanged, this, [this](int row) { showTrial(row); });
  pages->addTab(offline, tr("File benchmark"));

  auto *live = new QWidget(pages);
  auto *liveLayout = new QVBoxLayout(live);
  auto *importLive = new QPushButton(tr("Import live capture &report…"), live);
  liveLayout->addWidget(importLive, 0, Qt::AlignLeft);
  liveStatus = new QLabel(tr("Open the JSONL exported by the Linux VM stand."), live);
  liveStatus->setTextFormat(Qt::PlainText);
  liveStatus->setWordWrap(true);
  liveStatus->setObjectName("liveReportStatus");
  liveLayout->addWidget(liveStatus);
  liveTable = new QTableWidget(live);
  liveTable->setObjectName("livePhases");
  setupTable(liveTable,
             {tr("Repeat"), tr("Phase"), tr("Sent"), tr("Captured"), tr("Processed"), tr("Scores"),
              tr("Kernel losses"), tr("Ring skips"), tr("Capture queue losses"), tr("Score queue losses"),
              tr("Latency samples"), tr("Median ns"), tr("p95 ns"), tr("p99 ns")});
  liveLayout->addWidget(liveTable, 2);
  liveDetails = readout(live, "liveDetails", tr("Stand configuration and latency boundary"));
  liveLayout->addWidget(liveDetails, 1);
  connect(importLive, &QPushButton::clicked, this, [this] {
    const auto path = choosePath(this, tr("Import application benchmark JSONL"));
    if (!path.isEmpty())
      openLiveReport(path);
  });
  pages->addTab(live, tr("Live capture report"));
}

void PerformanceView::setActivity(bool busy) {
  run->setEnabled(!busy);
  importSeries->setEnabled(!busy);
  compare->setEnabled(!busy && series.has_value());
}

void PerformanceView::openSeries(const QString &path, bool asComparison) {
  const auto id = ++seriesGeneration;
  seriesStatus->setText(tr("Opening %1…").arg(path));
  importSeries->setEnabled(false);
  compare->setEnabled(false);
  BackgroundTask::startDetached(
      this, [path] { return readBenchmarkSeries(path); },
      [this, id, path, asComparison](auto result) {
        if (id != seriesGeneration)
          return;
        importSeries->setEnabled(true);
        if (!result || !*result) {
          const auto error = result ? result->error() : tr("Cannot open %1").arg(path);
          seriesStatus->setText(error);
          compare->setEnabled(series.has_value());
          emit seriesOpened(path, false, error);
          return;
        }
        const auto verification = (**result).verificationError;
        if (asComparison)
          comparison = std::move(**result);
        else {
          comparison.reset();
          series = std::move(**result);
        }
        compare->setEnabled(series.has_value());
        showSeries();
        emit seriesOpened(path, verification.isEmpty(), verification);
      });
}

void PerformanceView::showSeries() {
  if (!series)
    return;
  const auto key = rateKey(denominator->currentIndex());
  const auto counts = series->summary.value("counts").toObject();
  seriesStatus->setText(series->verificationError.isEmpty()
                            ? speedSummary(series->summary, key)
                            : tr("Series failed verification. %1").arg(series->verificationError));
  QStringList lines{
      tr("Series %1 • %2 repeats").arg(series->directory, jsonText(series->summary.value("trials"))),
      tr("Conditions %1 • Revision %2")
          .arg(jsonText(series->summary.value("conditions")), jsonText(series->summary.value("revision"))),
      tr("Records %1 • Accepted %2 • Score SHA-256 %3")
          .arg(jsonText(counts.value("records")), jsonText(counts.value("accepted")),
               jsonText(series->summary.value("score_sha256"))),
      tr("Input %1").arg(jsonText(series->summary.value("input")))};
  if (series->trials.empty())
    lines << tr("Aggregate only. Per-repeat data is unavailable.");
  if (comparison) {
    const auto issues = compareSeries(*series, *comparison);
    lines << tr("Comparison %1 • %2").arg(comparison->directory, speedSummary(comparison->summary, key));
    if (issues.isEmpty()) {
      const auto baseline = series->summary.value(key).toObject().value("median").toDouble();
      const auto other = comparison->summary.value(key).toObject().value("median").toDouble();
      lines << (baseline > 0
                    ? tr("Compatible series. Median change %1%").arg(100 * (other / baseline - 1), 0, 'f', 2)
                    : tr("Compatible series. The baseline median is zero."));
    } else {
      lines << issues;
    }
  }
  seriesDetails->setPlainText(lines.join('\n'));
  repeatTable->clearContents();
  repeatTable->setRowCount(int(series->trials.size()));
  for (int row = 0; row < repeatTable->rowCount(); ++row) {
    const auto &trial = series->trials[row];
    const auto stats = trial.run.value("benchmark").toObject();
    const QStringList fields{QString::number(trial.number),
                             jsonText(stats.value(key)),
                             jsonText(stats.value(denominator->currentIndex() == 0 ? "accepted_denominator"
                                                                                   : "records_denominator")),
                             jsonText(stats.value("wall_ns")),
                             jsonText(stats.value("cpu_seconds")),
                             jsonText(stats.value("peak_rss_kib"))};
    for (int column = 0; column < fields.size(); ++column)
      repeatTable->setItem(row, column, new QTableWidgetItem(fields[column]));
  }
  plot->showRates(series->trials, series->summary, key);
  if (repeatTable->rowCount()) {
    repeatTable->setCurrentCell(0, 0);
    showTrial(0);
  } else {
    trialDetails->clear();
  }
}

void PerformanceView::showTrial(int row) {
  if (!series || row < 0 || size_t(row) >= series->trials.size())
    return;
  const auto &trial = series->trials[row];
  const auto stats = trial.run.value("benchmark").toObject();
  const auto text = tr("Repeat %1 • Capture %2 • Score SHA-256 %3\n%4\nMeasurement: %5\n"
                       "Profile and PCAP: %6\nParameters: %7\n"
                       "Compiler: %8 • Qt %9 • Configuration %10\nMachine: %11 • Kernel %12")
                        .arg(QString::number(trial.number), jsonText(trial.run.value("capture_id")),
                             jsonText(trial.run.value("score_sha256")),
                             series->verificationError.isEmpty() ? tr("Score control check passed.")
                                                                 : series->verificationError,
                             jsonText(stats.value("measurement")), jsonText(trial.run.value("inputs")),
                             jsonText(trial.run.value("parameters")), jsonText(stats.value("compiler")),
                             jsonText(stats.value("qt")))
                        .arg(jsonText(stats.value("build_configuration")), jsonText(stats.value("machine")),
                             jsonText(stats.value("kernel")));
  trialDetails->setPlainText(text);
}

void PerformanceView::openLiveReport(const QString &path) {
  const auto id = ++liveGeneration;
  liveStatus->setText(tr("Reading %1…").arg(path));
  BackgroundTask::startDetached(
      this, [path] { return readLiveReport(path); },
      [this, id, path](auto result) {
        if (id != liveGeneration)
          return;
        if (!result || !*result) {
          liveTable->setRowCount(0);
          liveDetails->clear();
          liveStatus->setText(result ? result->error() : tr("Cannot read %1").arg(path));
          return;
        }
        showLive(**result);
      });
}

void PerformanceView::showLive(const LiveReport &report) {
  liveStatus->setText(report.warnings.isEmpty() ? tr("Loaded %1 stand phases").arg(report.phases.size())
                                                : report.warnings.join('\n'));
  liveTable->setRowCount(int(report.phases.size()));
  QStringList notes;
  if (!report.header.isEmpty())
    notes << tr("Stand configuration %1").arg(jsonText(report.header));
  for (int row = 0; row < liveTable->rowCount(); ++row) {
    const auto &phase = report.phases[row];
    const QStringList fields{"trial",
                             "profile",
                             "sent",
                             "captured",
                             "processed",
                             "scores",
                             "kernel_losses",
                             "ring_skips",
                             "capture_queue_losses",
                             "score_queue_losses"};
    const QStringList timings{"events", "median_ns", "p95_ns", "p99_ns"};
    const auto latency = phase.value("delivery_latency").toObject();
    int column = 0;
    for (const auto &key : fields)
      liveTable->setItem(row, column++, new QTableWidgetItem(jsonText(phase.value(key))));
    for (const auto &key : timings)
      liveTable->setItem(row, column++, new QTableWidgetItem(jsonText(latency.value(key))));
    notes << tr("Repeat %1, %2 • %3")
                 .arg(jsonText(phase.value("trial")), jsonText(phase.value("profile")),
                      jsonText(phase.value("latency_boundary")));
  }
  liveDetails->setPlainText(notes.join('\n'));
}
} // namespace experiments
