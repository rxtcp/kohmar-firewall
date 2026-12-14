#include "dataset_view.h"
#include "path_dialog.h"
#include "../../../Platform/qt/background_task.h"

#include <QCheckBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QFileInfo>
#include <QFormLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QTableWidget>
#include <QVBoxLayout>

namespace experiments {
namespace {
constexpr int stateColumn = 6;
}

DatasetView::DatasetView(QWidget *parent) : QWidget(parent) {
  auto *layout = new QVBoxLayout(this);
  editing = new QWidget(this);
  auto *editActions = new QHBoxLayout(editing);
  editActions->setContentsMargins(0, 0, 0, 0);
  const auto button = [this](QHBoxLayout *row, const QString &text, const QString &name) {
    auto *action = new QPushButton(text, this);
    action->setObjectName(name);
    row->addWidget(action);
    return action;
  };
  auto *open = button(editActions, tr("&Import manifest…"), "importDataset");
  auto *add = button(editActions, tr("&Add capture…"), "addDatasetCapture");
  auto *change = button(editActions, tr("&Edit capture…"), "editDatasetCapture");
  auto *remove = button(editActions, tr("Remove capture"), "removeDatasetCapture");
  editActions->addStretch();
  layout->addWidget(editing);

  auto *fileActions = new QHBoxLayout;
  auto *save = button(fileActions, tr("&Save manifest…"), "saveDataset");
  auto *inspect = button(fileActions, tr("&View selected run"), "viewDatasetRun");
  fileActions->addStretch();
  layout->addLayout(fileActions);
  status = new QLabel(tr("Select the captures to run or include in metrics."), this);
  status->setObjectName("datasetStatus");
  status->setTextFormat(Qt::PlainText);
  status->setWordWrap(true);
  layout->addWidget(status);

  table = new QTableWidget(this);
  table->setObjectName("datasetCaptures");
  table->setColumnCount(stateColumn + 1);
  table->setHorizontalHeaderLabels({tr("Include"), tr("Capture"), tr("PCAP"), tr("Annotation source"),
                                    tr("Group"), tr("Split"), tr("Run status")});
  table->setEditTriggers(QAbstractItemView::NoEditTriggers);
  table->setSelectionBehavior(QAbstractItemView::SelectRows);
  table->setSelectionMode(QAbstractItemView::SingleSelection);
  table->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
  table->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);
  table->horizontalHeader()->setStretchLastSection(true);
  layout->addWidget(table, 1);

  auto *tasks = new QHBoxLayout;
  batch = button(tasks, tr("&Run checked captures"), "runDataset");
  retry = button(tasks, tr("Retry failed capture"), "retryDataset");
  resume = button(tasks, tr("Continue remaining"), "continueDataset");
  discard = button(tasks, tr("Clear pending queue"), "discardDataset");
  metrics = button(tasks, tr("Calculate &metrics"), "calculateMetrics");
  layout->addLayout(tasks);
  setActivity(false, false);

  connect(open, &QPushButton::clicked, this, [this] {
    const auto path = choosePath(this, tr("Import experiment manifest"), {}, QFileDialog::ExistingFile,
                                 tr("JSON (*.json)"));
    if (!path.isEmpty())
      openManifest(path);
  });
  connect(save, &QPushButton::clicked, this, [this] {
    const auto path =
        choosePath(this, tr("Save experiment manifest"), {}, QFileDialog::AnyFile, tr("JSON (*.json)"));
    if (!path.isEmpty())
      saveManifest(path);
  });
  connect(add, &QPushButton::clicked, this, [this] { edit(-1); });
  connect(change, &QPushButton::clicked, this, [this] { edit(table->currentRow()); });
  connect(table, &QTableWidget::cellDoubleClicked, this, [this](int row) {
    if (editing->isEnabled())
      edit(row);
  });
  connect(remove, &QPushButton::clicked, this, [this] {
    const auto row = table->currentRow();
    if (row >= 0) {
      manifest.captures.removeAt(row);
      table->removeRow(row);
    }
  });
  connect(inspect, &QPushButton::clicked, this, [this] {
    const auto row = table->currentRow();
    if (row >= 0) {
      const auto path = manifest.captures.at(row).toObject().value("run").toString();
      if (!path.isEmpty())
        emit runRequested(path);
      else
        status->setText(tr("Select a capture with a result directory."));
    }
  });
  connect(batch, &QPushButton::clicked, this, &DatasetView::batchRequested);
  connect(retry, &QPushButton::clicked, this, &DatasetView::retryRequested);
  connect(resume, &QPushButton::clicked, this, &DatasetView::continueRequested);
  connect(discard, &QPushButton::clicked, this, &DatasetView::discardRequested);
  connect(metrics, &QPushButton::clicked, this, &DatasetView::metricsRequested);
}

void DatasetView::openManifest(const QString &path) {
  const auto id = ++generation;
  status->setText(tr("Reading manifest %1…").arg(path));
  setActivity(true, false);
  BackgroundTask::startDetached(
      this,
      [path] {
        auto source = readDatasetManifest(path);
        std::vector<bool> complete;
        if (source)
          for (const auto &row : source->captures)
            complete.push_back(completedRun(row.toObject()));
        return std::pair(std::move(source), std::move(complete));
      },
      [this, id, path](auto loaded) {
        if (id != generation)
          return;
        setActivity(false, false);
        if (!loaded || !loaded->first) {
          status->setText(loaded ? loaded->first.error() : tr("Cannot open %1").arg(path));
          return;
        }
        manifest = std::move(*loaded->first);
        table->setRowCount(0);
        for (int row = 0; row < manifest.captures.size(); ++row) {
          table->insertRow(row);
          setEntry(row, manifest.captures.at(row).toObject(),
                   loaded->second[row] ? tr("Ready") : tr("No complete run"));
        }
        status->setText(tr("Manifest: %1").arg(path));
      });
}

void DatasetView::saveManifest(const QString &path) {
  const auto saved = saveDatasetManifest(path, manifest);
  status->setText(saved ? tr("Saved %1").arg(path) : saved.error());
}

void DatasetView::edit(int row) {
  QDialog dialog(this);
  dialog.setWindowTitle(row < 0 ? tr("Add capture") : tr("Edit capture"));
  auto *layout = new QFormLayout(&dialog);
  auto entry = row < 0 ? QJsonObject{{"split", "test"}} : manifest.captures.at(row).toObject();
  const QList<std::pair<QString, QString>> fields{{"id", tr("Capture ID")},
                                                  {"dataset", tr("Dataset")},
                                                  {"version", tr("Dataset version")},
                                                  {"pcap", tr("PCAP path")},
                                                  {"run", tr("Score directory")},
                                                  {"group", tr("Original capture or scenario")},
                                                  {"device", tr("Device (optional)")},
                                                  {"split", tr("Split (train / validation / test)")},
                                                  {"label_source", tr("Annotation source")},
                                                  {"label_version", tr("Annotation version")},
                                                  {"label_format", tr("Annotation format (scenario / zeek)")},
                                                  {"label", tr("Scenario label (benign / malicious)")},
                                                  {"zeek", tr("Zeek log path")}};
  QList<std::pair<QString, QLineEdit *>> inputs;
  for (const auto &[field, title] : fields) {
    auto *input = new QLineEdit(entry.value(field).toString(), &dialog);
    auto *name = new QLabel(title, &dialog);
    name->setBuddy(input);
    inputs.push_back({field, input});
    if (field == "run" || field == "pcap" || field == "zeek") {
      auto *path = new QHBoxLayout;
      path->addWidget(input, 1);
      auto *browse = new QPushButton(tr("Browse…"), &dialog);
      browse->setAccessibleName(title);
      path->addWidget(browse);
      connect(browse, &QPushButton::clicked, &dialog, [input, field, title, &dialog] {
        const auto mode = field == "run" ? QFileDialog::Directory : QFileDialog::ExistingFile;
        const auto choice = choosePath(&dialog, title, input->text(), mode);
        if (!choice.isEmpty())
          input->setText(choice);
      });
      layout->addRow(name, path);
    } else {
      layout->addRow(name, input);
    }
  }
  auto *benign = new QCheckBox(tr("Wholly benign capture"), &dialog);
  benign->setChecked(entry.value("benign_capture").toBool());
  layout->addRow(benign);
  auto *actions = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
  layout->addRow(actions);
  connect(actions, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
  connect(actions, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
  if (dialog.exec() != QDialog::Accepted)
    return;
  for (const auto &[field, input] : inputs) {
    auto value = input->text().trimmed();
    if (value.isEmpty()) {
      entry.remove(field);
      continue;
    }
    if (field == "pcap" || field == "run" || field == "zeek")
      value = QFileInfo(value).absoluteFilePath();
    entry[field] = value;
  }
  if (entry.contains("benign_capture") || benign->isChecked())
    entry["benign_capture"] = benign->isChecked();
  if (row < 0) {
    row = table->rowCount();
    table->insertRow(row);
    manifest.captures.append(entry);
  } else {
    manifest.captures.replace(row, entry);
  }
  setEntry(row, entry, completedRun(entry) ? tr("Ready") : tr("No complete run"));
}

void DatasetView::setEntry(int row, const QJsonObject &entry, const QString &state) {
  if (!table->item(row, 0)) {
    auto *include = new QTableWidgetItem;
    include->setCheckState(Qt::Checked);
    table->setItem(row, 0, include);
  }
  const QStringList data{entry.value("id").toString(),           entry.value("pcap").toString(),
                         entry.value("label_source").toString(), entry.value("group").toString(),
                         entry.value("split").toString(),        state};
  for (int column = 0; column < data.size(); ++column) {
    auto *cell = new QTableWidgetItem(data[column]);
    cell->setToolTip(data[column]);
    table->setItem(row, column + 1, cell);
  }
}

std::vector<int> DatasetView::selectedRows() const {
  std::vector<int> selected;
  for (int row = 0; row < table->rowCount(); ++row)
    if (table->item(row, 0)->checkState() == Qt::Checked)
      selected.push_back(row);
  return selected;
}

void DatasetView::setRunState(int row, const QString &state, const QString &path) {
  if (!path.isEmpty()) {
    auto entry = manifest.captures.at(row).toObject();
    entry["run"] = path;
    manifest.captures.replace(row, entry);
  }
  table->item(row, stateColumn)->setText(state);
}

void DatasetView::setActivity(bool busy, bool paused) {
  editing->setEnabled(!busy && !paused);
  batch->setEnabled(!busy && !paused);
  retry->setVisible(paused);
  resume->setVisible(paused);
  discard->setVisible(paused);
  for (auto *action : {retry, resume, discard})
    action->setEnabled(paused && !busy);
  metrics->setEnabled(!busy);
}
} // namespace experiments
