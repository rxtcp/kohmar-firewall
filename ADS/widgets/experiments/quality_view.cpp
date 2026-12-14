#include "quality_view.h"
#include "path_dialog.h"
#include "../../../Platform/qt/background_task.h"

#include <QAbstractTableModel>
#include <QComboBox>
#include <QDir>
#include <QFileInfo>
#include <QGridLayout>
#include <QHeaderView>
#include <QLabel>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSplitter>
#include <QTableView>
#include <QVBoxLayout>

namespace experiments {
namespace {
QString label(const QJsonValue &value) {
  if (!value.isBool())
    return QObject::tr("Unknown");
  return value.toBool() ? QObject::tr("Malicious") : QObject::tr("Benign");
}

QString metricValue(const QJsonObject &metrics, const QString &key) {
  const auto item = metrics.value(key).toObject();
  const auto value = item.value("value");
  return value.isDouble() ? QString::number(value.toDouble(), 'g', 8)
                          : QObject::tr("Unavailable (%1)").arg(item.value("reason").toString());
}

QString fieldSummary(const QJsonObject &object, const QStringList &keys) {
  QStringList parts;
  for (const auto &key : keys)
    parts << jsonText(object.value(key));
  return parts.join(" / ");
}

std::vector<qint64> ids(const QJsonValue &value) {
  std::vector<qint64> result;
  const auto entries = value.toArray();
  for (const auto &entry : entries) {
    const auto id = entry.toDouble(-1);
    if (id > 0 && id <= 9007199254740991.0)
      result.push_back(qint64(id));
  }
  return result;
}
} // namespace

class UnitModel final : public QAbstractTableModel {
public:
  using QAbstractTableModel::QAbstractTableModel;
  void show(std::shared_ptr<const DatasetReport> value, int detector, int filter) {
    beginResetModel();
    report = std::move(value);
    order = report ? &report->rows.at(detector).at(filter) : nullptr;
    endResetModel();
  }

  QJsonObject unit(int row) const {
    return order && row >= 0 && size_t(row) < order->size() ? report->units[(*order)[row]] : QJsonObject{};
  }

  int rowCount(const QModelIndex &parent = {}) const override {
    return parent.isValid() || !order ? 0 : int(order->size());
  }
  int columnCount(const QModelIndex &parent = {}) const override { return parent.isValid() ? 0 : 6; }
  QVariant headerData(int section, Qt::Orientation orientation, int role) const override {
    if (orientation != Qt::Horizontal || role != Qt::DisplayRole)
      return {};
    return QStringList{tr("Unit"),  tr("Identifier"), tr("Capture / group"),
                       tr("Label"), tr("Decision"),   tr("Reason")}
        .at(section);
  }
  QVariant data(const QModelIndex &index, int role) const override {
    if (role != Qt::DisplayRole || !index.isValid())
      return {};
    const auto entry = unit(index.row());
    switch (index.column()) {
    case 0:
      return jsonText(entry.value("unit_type"));
    case 1:
      return jsonText(entry.value("unit_id"));
    case 2:
      return jsonText(entry.value(entry.contains("group") ? "group" : "capture_id"));
    case 3:
      return label(entry.value("actual"));
    case 4:
      return entry.contains("cell") ? jsonText(entry.value("cell")) : tr("Excluded");
    case 5:
      return entry.value("reason").toString().replace('_', ' ');
    default:
      return {};
    }
  }

private:
  std::shared_ptr<const DatasetReport> report;
  const std::vector<size_t> *order{};
};

QualityView::QualityView(QWidget *parent) : QWidget(parent) {
  auto *layout = new QVBoxLayout(this);
  auto *actions = new QHBoxLayout;
  importReport = new QPushButton(tr("Open &metrics report…"), this);
  actions->addWidget(importReport);
  detector = new QComboBox(this);
  detector->setObjectName("qualityDetector");
  detector->setAccessibleName(tr("Metrics detector"));
  detector->addItems({"PST", "SOM"});
  actions->addWidget(detector);
  actions->addStretch();
  layout->addLayout(actions);
  connect(importReport, &QPushButton::clicked, this, [this] {
    const auto path = choosePath(this, tr("Open dataset metrics"), {}, QFileDialog::ExistingFile,
                                 tr("JSON reports (*.json)"));
    if (!path.isEmpty())
      open(path, QFileInfo(path).absoluteDir().filePath("details.jsonl"));
  });
  headline = new QLabel(tr("Calculate metrics from the dataset or open an existing report."), this);
  headline->setObjectName("qualityHeadline");
  headline->setTextFormat(Qt::PlainText);
  headline->setWordWrap(true);
  layout->addWidget(headline);

  auto *confusion = new QGridLayout;
  confusion->addWidget(new QLabel(tr("Predicted malicious"), this), 0, 1);
  confusion->addWidget(new QLabel(tr("Predicted benign"), this), 0, 2);
  confusion->addWidget(new QLabel(tr("Labeled malicious"), this), 1, 0);
  confusion->addWidget(new QLabel(tr("Labeled benign"), this), 2, 0);
  constexpr std::array rows{1, 2, 1, 2};
  constexpr std::array columns{1, 1, 2, 2};
  const auto &cellKeys = confusionCells();
  for (int i = 0; i < int(matrix.size()); ++i) {
    auto *cell = new QPushButton(cellKeys[i], this);
    cell->setObjectName("cell" + cellKeys[i]);
    cell->setEnabled(false);
    matrix[i] = cell;
    confusion->addWidget(cell, rows[i], columns[i]);
    connect(cell, &QPushButton::clicked, this, [this, i] { unitFilter->setCurrentIndex(i + 1); });
  }
  layout->addLayout(confusion);

  auto *split = new QSplitter(Qt::Vertical, this);
  metrics = new QPlainTextEdit(split);
  metrics->setObjectName("qualityMetrics");
  metrics->setAccessibleName(tr("Metrics, annotation coverage and input checksums"));
  metrics->setReadOnly(true);
  auto *inspect = new QWidget(split);
  auto *inspection = new QVBoxLayout(inspect);
  inspection->setContentsMargins(0, 0, 0, 0);
  unitFilter = new QComboBox(inspect);
  unitFilter->setAccessibleName(tr("Evaluation units"));
  unitFilter->addItem(tr("All evaluation units"));
  unitFilter->addItems(cellKeys);
  unitFilter->addItem(tr("Excluded and unmatched"));
  inspection->addWidget(unitFilter);
  units = new QTableView(inspect);
  units->setObjectName("qualityUnits");
  unitModel = new UnitModel(units);
  units->setModel(unitModel);
  units->setSelectionBehavior(QAbstractItemView::SelectRows);
  units->setSelectionMode(QAbstractItemView::SingleSelection);
  units->horizontalHeader()->setStretchLastSection(true);
  inspection->addWidget(units, 2);
  unitDetails = new QPlainTextEdit(inspect);
  unitDetails->setObjectName("qualityUnitDetails");
  unitDetails->setAccessibleName(tr("Selected evaluation unit"));
  unitDetails->setReadOnly(true);
  inspection->addWidget(unitDetails, 1);
  auto *links = new QHBoxLayout;
  captureChoices = new QComboBox(inspect);
  captureChoices->setAccessibleName(tr("Capture parts"));
  links->addWidget(captureChoices, 1);
  viewCapture = new QPushButton(tr("Open linked &capture"), inspect);
  viewCapture->setEnabled(false);
  links->addWidget(viewCapture);
  inspection->addLayout(links);
  split->addWidget(metrics);
  split->addWidget(inspect);
  split->setStretchFactor(1, 2);
  layout->addWidget(split, 1);
  connect(detector, qOverload<int>(&QComboBox::currentIndexChanged), this, [this] { render(); });
  connect(unitFilter, qOverload<int>(&QComboBox::currentIndexChanged), this, [this] { showUnits(); });
  connect(units->selectionModel(), &QItemSelectionModel::currentRowChanged, this,
          [this](const QModelIndex &cell) { showUnit(cell.row()); });
  connect(viewCapture, &QPushButton::clicked, this, &QualityView::openCapture);
}

void QualityView::setImportEnabled(bool enabled) { importReport->setEnabled(enabled); }

void QualityView::open(const QString &path, const QString &details) {
  const auto id = ++generation;
  headline->setText(tr("Opening %1…").arg(path));
  BackgroundTask::startDetached(
      this, [path, details] { return readDatasetReport(path, details); },
      [this, path, id](auto result) {
        if (id != generation)
          return;
        if (!result || !*result) {
          const auto error = result ? result->error() : tr("Cannot read %1").arg(path);
          report.reset();
          render();
          headline->setText(error);
          emit opened(false, error);
          return;
        }
        reportDirectory = QFileInfo(path).absolutePath();
        report = std::make_shared<DatasetReport>(std::move(**result));
        render();
        emit opened(true, {});
      });
}

void QualityView::render() {
  const auto name = detector->currentText().toLower();
  const auto metric =
      report ? report->summary.value("detectors").toObject().value(name).toObject() : QJsonObject{};
  const auto confusion = metric.value("confusion").toObject();
  const auto &cellKeys = confusionCells();
  for (int i = 0; i < int(matrix.size()); ++i) {
    const auto key = cellKeys[i];
    matrix[i]->setText(report ? key + "  " + jsonText(confusion.value(key)) : key);
    matrix[i]->setEnabled(report && report->hasDetails && confusion.value(key).toDouble() > 0);
  }
  showUnits();
  if (!report) {
    metrics->clear();
    return;
  }
  const auto &root = report->summary;
  headline->setText(tr("%1 / %2 • %3 • Threshold %4")
                        .arg(jsonText(root.value("dataset")), jsonText(root.value("split")),
                             jsonText(metric.value("unit")), jsonText(metric.value("threshold"))) +
                    (report->detailsError.isEmpty() ? QString{} : "\n" + report->detailsError));

  const auto latency = metric.value("latency").toObject();
  const auto rules = root.value("rules").toObject();
  const auto input = root.value("input").toObject();
  const auto matching = root.value("matching").toObject();
  const auto field = [&](const QString &key) { return jsonText(metric.value(key)); };
  QStringList lines{
      tr("Precision %1 • Recall %2 • F1 %3")
          .arg(metricValue(metric, "precision"), metricValue(metric, "recall"), metricValue(metric, "f1")),
      tr("Annotation coverage %1 / %2 (%3) • Unknown %4 • Inapplicable %5 • Eligible without score %6")
          .arg(field("scored"), field("eligible"), metricValue(metric, "score_coverage"), field("unknown"),
               field("inapplicable"), field("eligible_without_score")),
      tr("Packet coverage %1 accepted / %2 read")
          .arg(jsonText(input.value("accepted")), jsonText(input.value("records"))),
      tr("Benign exposure %1 ns • %2 alerts • False alerts/hour %3")
          .arg(field("benign_exposure_ns"), field("benign_alerts"),
               metricValue(metric, "false_alerts_per_hour")),
      tr("Latency: %1").arg(jsonText(rules.value("latency"))),
      tr("Confirmed / measured / missed / EOF-only / unconfirmed: %1")
          .arg(fieldSummary(latency, {"confirmed", "measured", "missed", "eof_only", "unconfirmed"})),
      tr("Median latency: %1")
          .arg(latency.value("median_ns").isNull() ? jsonText(latency.value("reason"))
                                                   : jsonText(latency.value("median_ns")) + " ns")};
  if (root.value("label_format") == QJsonValue("zeek")) {
    const auto packets = matching.value("packets").toObject();
    const auto windows = matching.value("windows").toObject();
    const auto count = [](const QJsonObject &fields, const QString &key) {
      return QString::number(fields.value(key).toDouble(), 'f', 0);
    };
    lines << tr("Zeek packets • matched %1 • ambiguous %2 • incomplete %3 • unmatched %4 • unsupported %5")
                 .arg(count(packets, "matched"), count(packets, "ambiguous"), count(packets, "incomplete"),
                      count(packets, "unmatched"), count(packets, "unsupported"))
          << tr("Zeek flows • matched %1 • labeled without match %2 • incomplete %3")
                 .arg(count(matching.value("flows").toObject(), "matched"),
                      count(matching.value("flows").toObject(), "labeled_without_match"),
                      count(matching.value("flows").toObject(), "incomplete"))
          << tr("SOM windows • clean %1 • mixed %2 • incomplete %3 (mixed and incomplete may overlap)")
                 .arg(count(windows, "clean"), count(windows, "mixed"), count(windows, "incomplete"));
  } else {
    lines << tr("Scenario coverage by class %1").arg(jsonText(root.value("coverage_by_class")));
  }
  lines << tr("Profile SHA-256 %1").arg(jsonText(root.value("profile_sha256")));
  const auto captures = root.value("captures").toArray();
  for (const auto &item : captures) {
    const auto run = item.toObject();
    lines << tr("%1 • %2\nPCAP SHA-256 %3\nScores SHA-256 %4 • revision %5\nAnnotations %6 (%7)")
                 .arg(jsonText(run.value("id")), jsonText(run.value("pcap")),
                      jsonText(run.value("pcap_sha256")), jsonText(run.value("score_sha256")),
                      jsonText(run.value("revision")), jsonText(run.value("label_source")),
                      jsonText(run.value("label_version")));
    if (run.contains("zeek_sha256"))
      lines << tr("Zeek SHA-256 %1").arg(jsonText(run.value("zeek_sha256")));
  }
  metrics->setPlainText(lines.join('\n'));
}

void QualityView::showUnits() {
  unitModel->show(report, detector->currentIndex(), unitFilter->currentIndex());
  showUnit(-1);
  if (unitModel->rowCount())
    units->setCurrentIndex(unitModel->index(0, 0));
}

void QualityView::showUnit(int row) {
  captureChoices->clear();
  unitDetails->clear();
  const auto unit = unitModel->unit(row);
  viewCapture->setEnabled(!unit.isEmpty());
  if (unit.isEmpty())
    return;
  auto captures = unit.value("captures").toArray();
  if (unit.contains("capture_id"))
    captures.append(unit.value("capture_id"));
  for (const auto &capture : captures)
    captureChoices->addItem(capture.toString());
  QStringList description{tr("%1 %2 • Label %3")
                              .arg(jsonText(unit.value("unit_type")), jsonText(unit.value("unit_id")),
                                   label(unit.value("actual")))};
  if (unit.value("reason") == QJsonValue("no_score"))
    description << tr("Eligible without a score. The metrics count a negative decision.");
  else if (unit.value("reason").isString())
    description << tr("Excluded: %1").arg(unit.value("reason").toString().replace('_', ' '));
  if (unit.value("scored").toBool() && unit.value("predicted").isBool())
    description << tr("Detector decision: %1")
                       .arg(unit.value("predicted").toBool() ? tr("Alert") : tr("Below threshold"));
  if (unit.value("unit_type") == QJsonValue("window"))
    description << tr("Mixed %1 • Incomplete %2")
                       .arg(jsonText(unit.value("mixed")), jsonText(unit.value("incomplete")));
  if (unit.contains("start_ns"))
    description << tr("Flow start %1 ns • End %2 ns")
                       .arg(jsonText(unit.value("start_ns")), jsonText(unit.value("end_ns")));
  if (unit.contains("observation_ids"))
    description << tr("Linked observations %1 • Packet indices %2")
                       .arg(jsonText(unit.value("observation_ids")), jsonText(unit.value("packet_indices")));
  unitDetails->setPlainText(description.join('\n'));
}

void QualityView::openCapture() {
  if (!report || captureChoices->currentIndex() < 0)
    return;
  const auto captures = report->summary.value("captures").toArray();
  const auto selected = unitModel->unit(units->currentIndex().row());
  for (const auto &entry : captures) {
    const auto run = entry.toObject();
    if (run.value("id") == QJsonValue(captureChoices->currentText())) {
      const auto path = QDir(reportDirectory).absoluteFilePath(run.value("run").toString());
      emit linkedRun(path, detector->currentText().toLower(), ids(selected.value("observation_ids")),
                     ids(selected.value("packet_indices")));
      return;
    }
  }
}
} // namespace experiments
