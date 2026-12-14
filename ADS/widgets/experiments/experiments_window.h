#ifndef ADS_EXPERIMENTS_WINDOW_H
#define ADS_EXPERIMENTS_WINDOW_H

#include "experiment_process.h"

#include <QWidget>
#include <functional>
#include <optional>
#include <stop_token>
#include <vector>
#include <deque>
#include <QJsonArray>

class QComboBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QProgressBar;
class QPushButton;
class QTabWidget;

namespace experiments {
class ScoreView;
class DatasetView;
class QualityView;
class PerformanceView;

class ExperimentsWindow final : public QWidget {
  Q_OBJECT
public:
  explicit ExperimentsWindow(QWidget *parent = nullptr);
  bool closingAfterTask() const { return closeAfterTask; }

signals:
  void closedAfterTask();

protected:
  void closeEvent(QCloseEvent *event) override;
  void dragEnterEvent(QDragEnterEvent *event) override;
  void dropEvent(QDropEvent *event) override;

private:
  void startScore();
  void openRun(const QString &path, QString detector = {}, std::vector<qint64> observations = {},
               std::vector<qint64> packets = {});
  void finishScore(const ProcessResult &result);
  void cancelTask();
  void updatePcap();
  void showStatus(const QString &text);
  void setBusy(bool busy);
  void launch(Command command, std::function<void(const ProcessResult &)> complete);
  void addHistory(const QString &path, const QString &state, const QString &log = {});
  QString checkInputs(const QString &pcap, const QString &profile, const QString &program) const;
  QString newOutput(const QString &name) const;
  QString script(const QString &name) const;
  void startBatch();
  void runNextCapture();
  void finishBatchCapture(int row, const ProcessResult &result, bool valid, const QString &error);
  void endBatch(bool cancelled);
  void calculateMetrics();
  void startBenchmark(int repeats, const QString &conditions);

  struct Batch {
    QJsonArray captures;
    std::deque<int> queued;
    QString profile;
    QString evaluator;
    QString directory;
    int total{};
    int completed{};
    std::optional<int> failed;
    std::stop_source stop;
    bool paused{};
  };
  std::optional<Batch> batch;

  ExperimentProcess process;
  std::function<void(const ProcessResult &)> onFinished;
  std::optional<ProcessResult> pendingScore;
  std::optional<ProcessResult> pendingMetrics;
  std::optional<ProcessResult> pendingBenchmark;
  ScoreView *scores;
  DatasetView *dataset;
  QualityView *quality;
  PerformanceView *performance;
  QTabWidget *tabs;
  QLineEdit *pcap;
  QLineEdit *profile;
  QLineEdit *evaluator;
  QLineEdit *workspace;
  QLineEdit *scripts;
  QLabel *fileInfo;
  QLabel *status;
  QComboBox *history;
  QProgressBar *progress;
  QPlainTextEdit *diagnostics;
  QPushButton *start;
  QPushButton *cancelButton;
  bool busy{};
  bool closeAfterTask{};
};
} // namespace experiments
#endif
