#include "experiment_process.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <csignal>
#include <unistd.h>

namespace experiments {
namespace {
void prepareChild() {
  // The main ADS reads SIGTERM through signalfd. Evaluators must receive it normally.
  sigset_t signalsToUnblock{};
  sigemptyset(&signalsToUnblock);
  sigaddset(&signalsToUnblock, SIGTERM);
  if (sigprocmask(SIG_UNBLOCK, &signalsToUnblock, nullptr) < 0 || setpgid(0, 0) < 0)
    _exit(126);
}

class EvaluatorProcess final : public QProcess {
public:
#if QT_VERSION >= QT_VERSION_CHECK(6, 0, 0)
  EvaluatorProcess() { setChildProcessModifier(prepareChild); }
#else
protected:
  void setupChildProcess() override { prepareChild(); }
#endif
};
} // namespace

ExperimentProcess::ExperimentProcess(QObject *parent)
    : QObject(parent), process(std::make_unique<EvaluatorProcess>()) {
  refresh.setInterval(250);
  deadline.setSingleShot(true);
  deadline.setInterval(1500);
  process->setProcessChannelMode(QProcess::MergedChannels);
  connect(&refresh, &QTimer::timeout, this, &ExperimentProcess::statusChanged);
  connect(&deadline, &QTimer::timeout, this, [this] { stopGroup(SIGKILL); });
  connect(process.get(), &QProcess::started, this, [this] {
    group = process->processId();
    if (cancelled) {
      stopGroup(SIGTERM);
      deadline.start();
    }
    emit statusChanged();
  });
  connect(process.get(), &QProcess::readyRead, this, &ExperimentProcess::collectOutput);
  connect(process.get(), &QProcess::errorOccurred, this, [this](QProcess::ProcessError error) {
    if (error == QProcess::FailedToStart) {
      outputTail = process->errorString().toUtf8();
      if (log.isOpen())
        log.write(outputTail + '\n');
      complete(false);
    }
  });
  connect(process.get(), qOverload<int, QProcess::ExitStatus>(&QProcess::finished), this,
          [this](int code, QProcess::ExitStatus status) {
            collectOutput();
            if (log.isOpen())
              log.write("\nExit: " + QByteArray::number(code) +
                        (status == QProcess::CrashExit ? " (signal)\n" : "\n"));
            complete(code == 0 && status == QProcess::NormalExit);
          });
}

ExperimentProcess::~ExperimentProcess() {
  if (running()) {
    process->disconnect(this);
    if (process->state() == QProcess::Starting && process->waitForStarted(1500))
      group = process->processId();
    stopGroup(SIGTERM);
    process->waitForFinished(1500);
    stopGroup(SIGKILL);
    if (process->state() != QProcess::NotRunning)
      process->kill();
    process->waitForFinished(1500);
  }
}

bool ExperimentProcess::running() const { return elapsed.isValid(); }

QString ExperimentProcess::status() const {
  if (!running())
    return {};
  const auto seconds = elapsed.elapsed() / 1000;
  if (cancelled)
    return tr("Cancelling %1… (%2 s)").arg(command.label).arg(seconds);
  if (process->state() == QProcess::Starting)
    return tr("Starting %1…").arg(command.label);
  return tr("Running %1… (%2 s)").arg(command.label).arg(seconds);
}

void ExperimentProcess::start(Command request) {
  Q_ASSERT(!running());
  command = std::move(request);
  group = 0;
  cancelled = false;
  outputTail.clear();
  log.setFileName(command.output + ".log");
  if (!log.open(QIODevice::WriteOnly | QIODevice::NewOnly)) {
    emit finished({command, {}, tr("Cannot write launch log %1: %2").arg(log.fileName(), log.errorString())});
    return;
  }
  auto argv = QJsonArray::fromStringList(command.arguments);
  argv.prepend(command.program);
  log.write(QJsonDocument(argv).toJson(QJsonDocument::Compact) + "\n");
  elapsed.start();
  refresh.start();
  process->start(command.program, command.arguments);
  emit statusChanged();
}

void ExperimentProcess::cancel() {
  if (!running() || cancelled)
    return;
  cancelled = true;
  stopGroup(SIGTERM);
  deadline.start();
  emit statusChanged();
}

void ExperimentProcess::stopGroup(int signal) {
  if (group > 0) {
    if (::kill(-static_cast<pid_t>(group), signal) < 0 && process->state() == QProcess::Running) {
      if (signal == SIGKILL)
        process->kill();
      else
        process->terminate();
    }
  }
}

void ExperimentProcess::collectOutput() {
  const auto data = process->readAll();
  if (log.isOpen()) {
    log.write(data);
    log.flush();
  }
  outputTail.append(data);
  constexpr int retainedBytes = 65536;
  if (outputTail.size() > retainedBytes)
    outputTail.remove(0, outputTail.size() - retainedBytes);
}

void ExperimentProcess::complete(bool success) {
  collectOutput();
  if (cancelled)
    stopGroup(SIGKILL);
  deadline.stop();
  refresh.stop();
  elapsed.invalidate();
  if (log.isOpen())
    log.close();
  emit finished({command, log.fileName(), QString::fromUtf8(outputTail).trimmed(), success, cancelled});
}
} // namespace experiments
