#ifndef ADS_EXPERIMENT_QUALITY_VIEW_H
#define ADS_EXPERIMENT_QUALITY_VIEW_H

#include "dataset_report.h"

#include <QWidget>
#include <array>
#include <memory>

class QComboBox;
class QLabel;
class QPlainTextEdit;
class QPushButton;
class QTableView;

namespace experiments {
class UnitModel;

class QualityView final : public QWidget {
  Q_OBJECT

public:
  explicit QualityView(QWidget *parent = nullptr);
  void open(const QString &path, const QString &details = {});
  void setImportEnabled(bool enabled);

signals:
  void linkedRun(const QString &path, const QString &detector, std::vector<qint64> observations,
                 std::vector<qint64> packets);
  void opened(bool success, const QString &error);

private:
  void render();
  void showUnits();
  void showUnit(int row);
  void openCapture();

  QComboBox *detector;
  QComboBox *unitFilter;
  QComboBox *captureChoices;
  std::array<QPushButton *, 4> matrix{};
  QLabel *headline;
  QPlainTextEdit *metrics;
  QPlainTextEdit *unitDetails;
  QTableView *units;
  UnitModel *unitModel;
  QPushButton *viewCapture;
  QPushButton *importReport;
  std::shared_ptr<const DatasetReport> report;
  QString reportDirectory;
  unsigned generation{};
};
} // namespace experiments
#endif
