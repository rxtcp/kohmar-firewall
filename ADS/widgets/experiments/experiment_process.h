#ifndef ADS_EXPERIMENT_PROCESS_H
#define ADS_EXPERIMENT_PROCESS_H

#include <QElapsedTimer>
#include <QFile>
#include <QProcess>
#include <QStringList>
#include <QTimer>
#include <memory>

namespace experiments {
struct Command {
  QString program;
  QStringList arguments;
  QString output;
  QString label;
};

struct ProcessResult {
  Command command;
  QString log;
  QString diagnostic;
  bool success{};
  bool cancelled{};
};

class ExperimentProcess final : public QObject {
  Q_OBJECT

public:
  explicit ExperimentProcess(QObject *parent = nullptr);
  ~ExperimentProcess() override;
  void start(Command command);
  void cancel();
  bool running() const;
  QString status() const;

signals:
  void statusChanged();
  void finished(const ProcessResult &result);

private:
  void collectOutput();
  void stopGroup(int signal);
  void complete(bool success);

  std::unique_ptr<QProcess> process;
  Command command;
  QFile log;
  QByteArray outputTail;
  QElapsedTimer elapsed;
  QTimer refresh;
  QTimer deadline;
  qint64 group{};
  bool cancelled{};
};
} // namespace experiments
#endif
