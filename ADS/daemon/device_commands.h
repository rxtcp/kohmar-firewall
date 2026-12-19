#ifndef ADS_DEVICE_COMMANDS_H
#define ADS_DEVICE_COMMANDS_H

#include "../../Detection/application/detector_training.h"
#include "../../Platform/qt/background_task.h"
#include "../../Policy/domain/saved_policy.h"

#include <QDeadlineTimer>
#include <QJsonArray>
#include <QJsonObject>
#include <QObject>
#include <QTimer>
#include <chrono>
#include <functional>

class AdsApplication;

namespace device {
struct Lifecycle {
  QString stopRequest;
  QString resumeId;
  std::function<std::chrono::steady_clock::time_point()> now = std::chrono::steady_clock::now;
};

class Commands final : public QObject {
public:
  Commands(AdsApplication &application, QString device, QString boot, QString journal,
           Lifecycle lifecycle = {});
  bool managed() const { return !lifecycle.stopRequest.isEmpty(); }
  QJsonObject snapshot() const;
  QJsonArray results() const;
  void receive(const QJsonArray &commands, const QJsonArray &acknowledgements);

private:
  bool persist(QJsonObject next);
  void execute(const QString &id, const QString &type, const QJsonObject &parameters);
  void complete(const QString &id, QString status, QString detail = {}, QJsonObject data = {});
  void checkGuard();
  void acceptTrial(const QJsonObject &receipt);
  QJsonObject guardView() const;
  bool handOff(const QString &id, const QJsonObject &parameters);
  bool filterMatches(const QJsonObject &command) const;
  void reconcile();
  void reconcileWithdrawals();

  AdsApplication &application;
  const QString device;
  const QString boot;
  const QString journal;
  QJsonObject records;
  QJsonObject acknowledged;
  QJsonObject policyView;
  const Lifecycle lifecycle;
  struct Guard {
    QString id;
    bool trial;
    std::chrono::steady_clock::time_point deadline;
    QString phase;
  };
  std::optional<Guard> guard;
  QTimer watchdog;
  const QDeadlineTimer resumeDeadline{30000};
  std::optional<policy::FilterState> filter;
  QJsonArray observedRules;
  bool haveObservedRules = false;
  QString running;
  TcpTraining tcp;
  FlowTraining som;
  BackgroundTask training;
  bool journalAvailable = true;
  bool tcpRecording = false;
  bool somRecording = false;
};
} // namespace device
#endif
