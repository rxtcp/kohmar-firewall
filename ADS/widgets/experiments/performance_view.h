#ifndef ADS_EXPERIMENT_PERFORMANCE_VIEW_H
#define ADS_EXPERIMENT_PERFORMANCE_VIEW_H

#include "performance_report.h"

#include <QWidget>
#include <optional>

class QComboBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QSpinBox;
class QTableWidget;

namespace experiments {
class RatePlot;

class PerformanceView final : public QWidget {
  Q_OBJECT

public:
  explicit PerformanceView(QWidget *parent = nullptr);
  void setActivity(bool busy);
  void openSeries(const QString &path, bool comparison = false);
  void openLiveReport(const QString &path);

signals:
  void benchmarkRequested(int repeats, const QString &conditions);
  void seriesOpened(const QString &path, bool verified, const QString &error);

private:
  void showSeries();
  void showTrial(int row);
  void showLive(const LiveReport &report);

  QPushButton *run;
  QPushButton *importSeries;
  QPushButton *compare;
  QLabel *seriesStatus;
  QLabel *liveStatus;
  QComboBox *denominator;
  QPlainTextEdit *seriesDetails;
  QPlainTextEdit *trialDetails;
  QPlainTextEdit *liveDetails;
  QTableWidget *repeatTable;
  QTableWidget *liveTable;
  RatePlot *plot;
  std::optional<BenchmarkSeries> series;
  std::optional<BenchmarkSeries> comparison;
  unsigned seriesGeneration{};
  unsigned liveGeneration{};
};
} // namespace experiments
#endif
