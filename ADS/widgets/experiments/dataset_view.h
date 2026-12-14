#ifndef ADS_EXPERIMENT_DATASET_VIEW_H
#define ADS_EXPERIMENT_DATASET_VIEW_H

#include "dataset_report.h"

#include <QWidget>

class QLabel;
class QPushButton;
class QTableWidget;

namespace experiments {
class DatasetView final : public QWidget {
  Q_OBJECT

public:
  explicit DatasetView(QWidget *parent = nullptr);
  void openManifest(const QString &path);
  void saveManifest(const QString &path);
  DatasetManifest snapshot() const { return manifest; }
  std::vector<int> selectedRows() const;
  void setRunState(int row, const QString &state, const QString &path = {});
  void setActivity(bool busy, bool paused);

signals:
  void batchRequested();
  void retryRequested();
  void continueRequested();
  void discardRequested();
  void metricsRequested();
  void runRequested(const QString &path);

private:
  void edit(int row);
  void setEntry(int row, const QJsonObject &entry, const QString &state);

  DatasetManifest manifest;
  unsigned generation{};
  QLabel *status;
  QTableWidget *table;
  QWidget *editing;
  QPushButton *batch;
  QPushButton *retry;
  QPushButton *resume;
  QPushButton *discard;
  QPushButton *metrics;
};
} // namespace experiments
#endif
