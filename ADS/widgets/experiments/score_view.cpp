#include "score_view.h"
#include "../../../Platform/qt/background_task.h"

#include <QCheckBox>
#include <QComboBox>
#include <QHeaderView>
#include <QLabel>
#include <QPainter>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QScrollBar>
#include <QSignalBlocker>
#include <QSpinBox>
#include <QSplitter>
#include <QTableView>
#include <QTimer>
#include <QVBoxLayout>
#include <algorithm>

namespace experiments {
class PacketCoverage final : public QWidget {
public:
  explicit PacketCoverage(QWidget *parent) : QWidget(parent) {
    setFixedHeight(7);
    setAccessibleName(tr("Accepted and skipped record proportions. Counts appear above the bar."));
  }

  void setCounts(const QJsonObject &counts) {
    const auto skipped = counts.value("skipped").toObject();
    values = {counts.value("accepted").toDouble(), skipped.value("non_ipv4").toDouble(),
              skipped.value("truncated").toDouble(), skipped.value("malformed").toDouble(),
              skipped.value("fragment").toDouble()};
    total = counts.value("records").toDouble();
    setVisible(total > 0);
    update();
  }

protected:
  void paintEvent(QPaintEvent *) override {
    QPainter painter(this);
    const std::array colors{palette().link().color(), palette().dark().color(), QColor(184, 112, 52),
                            QColor(190, 65, 55), palette().mid().color()};
    double previous = 0;
    for (size_t i = 0; i < values.size() && total > 0; ++i) {
      const auto from = qRound(previous / total * width());
      previous += values[i];
      const auto to = qRound(previous / total * width());
      painter.fillRect(QRect(from, 0, to - from, height()), colors[i]);
    }
  }

private:
  std::array<double, 5> values{};
  double total{};
};

namespace {
constexpr int panSteps = 1000000;

QString countLine(const QJsonObject &values, const QStringList &names) {
  QStringList result;
  for (const auto &name : names)
    result << jsonText(values.value(name));
  return result.join(" / ");
}

QString summaryText(const ScoreReport &report) {
  const auto counts = report.manifest.value("counts").toObject();
  const auto records = counts.value("records").toDouble();
  const auto accepted = counts.value("accepted").toDouble();
  const auto scores = counts.value("scores").toObject();
  const auto alerts = counts.value("alerts").toObject();
  QStringList lines{
      QObject::tr("%1 • %2 • Read %3 • Accepted %4 • Skipped %5")
          .arg(report.packetWarning.isEmpty() ? QObject::tr("Complete") : QObject::tr("Incomplete"),
               report.capture, jsonText(counts.value("records")), jsonText(counts.value("accepted")))
          .arg(records - accepted, 0, 'f', 0),
      QObject::tr("PST scores / alerts %1 • SOM scores / alerts %2")
          .arg(jsonText(scores.value("pst")) + " / " + jsonText(alerts.value("pst")),
               jsonText(scores.value("som")) + " / " + jsonText(alerts.value("som"))),
      QObject::tr("Skipped (non-IPv4 / truncated / malformed / fragments) %1")
          .arg(countLine(counts.value("skipped").toObject(),
                         {"non_ipv4", "truncated", "malformed", "fragment"})),
      QObject::tr("Losses (kernel / ring / capture queue / score queue) %1")
          .arg(countLine(counts.value("losses").toObject(),
                         {"kernel", "ring", "capture_queue", "score_queue"})),
      QObject::tr("Score SHA-256 %1").arg(report.manifest.value("score_sha256").toString())};
  if (report.rows.empty()) {
    if (!records)
      lines << QObject::tr("The capture contains no records.");
    else if (!accepted)
      lines << QObject::tr("The capture contains no eligible IPv4 records.");
    else
      lines << QObject::tr("No valid scores were produced.");
  }
  if (!report.packetWarning.isEmpty())
    lines << report.packetWarning;
  if (!report.packetOffsets.empty() || !report.rows.empty())
    lines << QObject::tr("Marker: vertical stroke = alert; triangle = timeout; square = EOF. "
                         "The SOM bar covers packet arrival, and its marker shows closing time.");
  return lines.join('\n');
}
} // namespace

ScoreView::ScoreView(QWidget *parent) : QWidget(parent) {
  auto *layout = new QVBoxLayout(this);
  summary = new QLabel(tr("Open a score result or run a PCAP."), this);
  summary->setObjectName("scoreSummary");
  summary->setTextFormat(Qt::PlainText);
  summary->setWordWrap(true);
  summary->setTextInteractionFlags(Qt::TextSelectableByMouse);
  layout->addWidget(summary);
  coverage = new PacketCoverage(this);
  coverage->hide();
  layout->addWidget(coverage);

  auto *controls = new QHBoxLayout;
  detectors = new QComboBox(this);
  detectors->setAccessibleName(tr("Detector"));
  detectors->addItems({tr("All detectors"), "PST", "SOM"});
  alerts = new QCheckBox(tr("&Alerts only"), this);
  hideEof = new QCheckBox(tr("Hide &EOF"), this);
  controls->addWidget(detectors);
  controls->addWidget(alerts);
  controls->addWidget(hideEof);
  auto *next = new QPushButton(tr("Next linked score"), this);
  next->setEnabled(false);
  connect(next, &QPushButton::clicked, this, [this] {
    if (!report || related.empty())
      return;
    relatedPosition = (relatedPosition + 1) % int(related.size());
    const auto detector = relatedDetector == "pst" ? Detector::Pst : Detector::Som;
    selectRow(report->find(detector, related[relatedPosition]), true);
  });
  connect(this, &ScoreView::opened, next,
          [this, next](const QString &, bool) { next->setEnabled(related.size() > 1 && bool(report)); });
  controls->addWidget(next);
  controls->addStretch();
  auto *zoomLabel = new QLabel(tr("&Zoom"), this);
  zoom = new QSpinBox(this);
  zoom->setRange(1, 1000000);
  zoom->setSuffix("×");
  zoomLabel->setBuddy(zoom);
  controls->addWidget(zoomLabel);
  controls->addWidget(zoom);
  auto *fit = new QPushButton(tr("&Full capture"), this);
  controls->addWidget(fit);
  layout->addLayout(controls);

  timeline = new Timeline(this);
  layout->addWidget(timeline);
  pan = new QScrollBar(Qt::Horizontal, this);
  pan->setAccessibleName(tr("Time position"));
  layout->addWidget(pan);
  connect(zoom, qOverload<int>(&QSpinBox::valueChanged), this, [this] { updateTimeRange(); });
  connect(pan, &QScrollBar::valueChanged, this, [this] { updateTimeRange(); });
  connect(fit, &QPushButton::clicked, this, [this] { zoom->setValue(1); });

  auto *split = new QSplitter(Qt::Vertical, this);
  table = new QTableView(split);
  table->setObjectName("observationTable");
  table->setAccessibleName(tr("Detector observations"));
  filter.setSourceModel(&model);
  filter.setSortRole(Qt::UserRole);
  table->setModel(&filter);
  table->setSelectionBehavior(QAbstractItemView::SelectRows);
  table->setSelectionMode(QAbstractItemView::SingleSelection);
  table->setSortingEnabled(true);
  table->horizontalHeader()->setSortIndicator(-1, Qt::AscendingOrder);
  table->horizontalHeader()->setStretchLastSection(true);
  split->addWidget(table);
  details = new QPlainTextEdit(split);
  details->setObjectName("observationDetails");
  details->setAccessibleName(tr("Selected observation and packet metadata"));
  details->setReadOnly(true);
  split->addWidget(details);
  split->setStretchFactor(0, 2);
  layout->addWidget(split, 1);

  const auto applyFilter = [this] {
    filter.setFilters(detectors->currentIndex(), alerts->isChecked(), hideEof->isChecked());
    timeline->setFilter(detectors->currentIndex(), alerts->isChecked(), hideEof->isChecked());
    if (report && lastCapture == report->capture)
      selectRow(report->find(lastDetector, lastObservation), false);
  };
  connect(detectors, qOverload<int>(&QComboBox::currentIndexChanged), this, applyFilter);
  connect(alerts, &QCheckBox::toggled, this, applyFilter);
  connect(hideEof, &QCheckBox::toggled, this, applyFilter);
  connect(table->selectionModel(), &QItemSelectionModel::currentRowChanged, this,
          [this](const QModelIndex &cell) {
            const int row = filter.mapToSource(cell).row();
            if (row >= 0) {
              const auto &entry = report->rows[row];
              const auto duration = std::max(qint64{1}, report->duration);
              const auto span = std::max(qint64{1}, duration / zoom->value());
              const auto maximum = duration - span;
              const auto start = qint64(static_cast<long double>(maximum) * pan->value() / panSteps);
              if (maximum && (entry.closed < start || entry.closed > start + span)) {
                const auto centered = std::clamp(entry.closed - span / 2, qint64{0}, maximum);
                pan->setValue(qRound(double(centered) / double(maximum) * panSteps));
              }
            }
            showSelection(row);
          });
  connect(timeline, &Timeline::activated, this, [this](int row) { selectRow(row, false); });
  updateTimeRange();
}

ScoreView::~ScoreView() { loadStop.request_stop(); }

void ScoreView::open(const QString &path, QString detector, std::vector<qint64> observations,
                     std::vector<qint64> packets) {
  loadStop.request_stop();
  loadStop = std::stop_source{};
  summary->setText(tr("Indexing %1…").arg(path));
  const auto import = ++generation;
  BackgroundTask::startDetached(
      this, [path, stop = loadStop.get_token()] { return readScoreReport(path, stop); },
      [this, import, path, detector = std::move(detector), observations = std::move(observations),
       packets = std::move(packets)](auto result) {
        if (import != generation)
          return;
        related = observations;
        relatedPosition = 0;
        relatedDetector = detector;
        if (!result || !*result) {
          showReport(nullptr);
          summary->setText(tr("Could not open result. %1").arg(result ? result->error() : path));
          emit opened(runDirectory(path), false);
          return;
        }
        showReport(std::make_shared<ScoreReport>(std::move(**result)));
        if (!related.empty()) {
          detectors->setCurrentIndex(0);
          alerts->setChecked(false);
          hideEof->setChecked(false);
          selectRow(report->find(detector == "pst" ? Detector::Pst : Detector::Som, related.front()), true);
        } else if (!packets.empty()) {
          table->setCurrentIndex({});
          const auto selection = ++detailGeneration;
          BackgroundTask::startDetached(
              this, [snapshot = report, packets] { return snapshot->describePackets(packets); },
              [this, selection](auto result) {
                if (selection == detailGeneration)
                  details->setPlainText(tr("Linked packets from a unit without a score.\n%1")
                                            .arg(result ? (*result ? **result : result->error())
                                                        : tr("Cannot read packet metadata.")));
              });
        }
        emit opened(report->directory, report->packetWarning.isEmpty());
      });
}

void ScoreView::showFailure(const QString &text) {
  loadStop.request_stop();
  ++generation;
  showReport(nullptr);
  summary->setText(text);
}

void ScoreView::showReport(std::shared_ptr<const ScoreReport> value) {
  ++detailGeneration;
  report = std::move(value);
  coverage->setCounts(report ? report->manifest.value("counts").toObject() : QJsonObject{});
  model.setReport(report);
  timeline->setReport(report);
  details->clear();
  zoom->setValue(1);
  updateTimeRange();
  if (!report)
    return;
  summary->setText(summaryText(*report));
  if (lastCapture == report->capture)
    selectRow(report->find(lastDetector, lastObservation), false);
}

void ScoreView::selectRow(int row, bool bringIntoView) {
  const auto index = filter.mapFromSource(model.index(row, 0));
  if (!index.isValid()) {
    if (row >= 0 && bringIntoView)
      details->setPlainText(tr("The linked unit has no score in this result."));
    return;
  }
  table->setCurrentIndex(index);
  table->scrollTo(index);
  if (bringIntoView)
    table->setFocus();
}

void ScoreView::showSelection(int row) {
  timeline->select(row);
  const auto selection = ++detailGeneration;
  details->clear();
  if (!report || row < 0)
    return;
  lastCapture = report->capture;
  lastDetector = report->rows[row].detector();
  lastObservation = report->rows[row].id;
  details->setPlainText(tr("Reading observation %1…").arg(lastObservation));
  QTimer::singleShot(30, this, [this, row, selection] {
    if (selection != detailGeneration)
      return;
    BackgroundTask::startDetached(
        this, [snapshot = report, row] { return snapshot->describe(row); },
        [this, selection](auto result) {
          if (selection == detailGeneration)
            details->setPlainText(result ? (*result ? **result : result->error())
                                         : tr("Could not read observation."));
        });
  });
}

void ScoreView::updateTimeRange() {
  const auto duration = std::max(qint64{1}, report ? report->duration : qint64{0});
  const auto span = std::max(qint64{1}, duration / zoom->value());
  const QSignalBlocker blocker(pan);
  pan->setRange(0, span == duration ? 0 : panSteps);
  pan->setPageStep(std::max(1, panSteps / zoom->value()));
  pan->setSingleStep(std::max(1, pan->pageStep() / 10));
  const auto start = qint64(static_cast<long double>(duration - span) * pan->value() / panSteps);
  timeline->setViewport(start, span);
}
} // namespace experiments
