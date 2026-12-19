#ifndef ADS_DEVICE_COMMANDS_H
#define ADS_DEVICE_COMMANDS_H

#include "../../Detection/application/detector_training.h"
#include "../../Platform/qt/background_task.h"

#include <QJsonArray>
#include <QJsonObject>
#include <QObject>

class AdsApplication;

namespace device {
class Commands final : public QObject {
public:
  Commands(AdsApplication &application, QString device, QString boot, QString journal);
  QJsonObject snapshot() const;
  QJsonArray results() const;
  void receive(const QJsonArray &commands, const QJsonArray &acknowledgements);

private:
  bool persist(QJsonObject next);
  void execute(const QString &id, const QString &type, const QJsonObject &parameters);
  void complete(const QString &id, QString status, QString detail = {}, QJsonObject data = {});
  void reconcile();
  void reconcileWithdrawals();

  AdsApplication &application;
  const QString device;
  const QString boot;
  const QString journal;
  QJsonObject records;
  QJsonObject acknowledged;
  QJsonObject policyView;
  QJsonObject filter;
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
