#ifndef ADS_EXPERIMENT_SCORE_VIEW_H
#define ADS_EXPERIMENT_SCORE_VIEW_H

#include "observation_model.h"
#include "timeline.h"
#include <QWidget>

class QCheckBox;
class QComboBox;
class QLabel;
class QPlainTextEdit;
class QScrollBar;
class QSpinBox;
class QTableView;

namespace experiments {
class PacketCoverage;
class ScoreView final : public QWidget {
  Q_OBJECT
public:
  explicit ScoreView(QWidget *parent = nullptr);
  ~ScoreView() override;
  void open(const QString &path, QString detector = {}, std::vector<qint64> observations = {},
            std::vector<qint64> packets = {});
  void showFailure(const QString &text);

signals:
  void opened(const QString &directory, bool complete);

private:
  void showReport(std::shared_ptr<const ScoreReport> value);
  void selectRow(int row, bool bringIntoView);
  void showSelection(int row);
  void updateTimeRange();

  ObservationModel model;
  ObservationFilter filter;
  Timeline *timeline;
  QTableView *table;
  QComboBox *detectors;
  QCheckBox *alerts;
  QCheckBox *hideEof;
  QLabel *summary;
  PacketCoverage *coverage;
  QPlainTextEdit *details;
  QSpinBox *zoom;
  QScrollBar *pan;
  std::shared_ptr<const ScoreReport> report;
  std::stop_source loadStop;
  unsigned generation{};
  unsigned detailGeneration{};
  QString lastCapture;
  Detector lastDetector{};
  qint64 lastObservation{};
  std::vector<qint64> related;
  int relatedPosition{};
  QString relatedDetector;
};
} // namespace experiments
#endif
