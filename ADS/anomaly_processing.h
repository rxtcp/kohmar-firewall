#ifndef ADS_ANOMALY_PROCESSING_H
#define ADS_ANOMALY_PROCESSING_H

#include "alert_history.h"

#include <QObject>
#include <functional>

class PacksReceiver;
class AutomaticRules;

class AnomalyProcessing : public QObject {
public:
  struct Settings {
    const int &threshold;
    const bool &generateRules;
    UnixSemaphore &guard;
  };

  struct AlertUpdate {
    AlertHistory::AddedAlert history;
    QTime time;
    double score;
  };

  struct TcpAlertUpdate {
    AlertUpdate alert;
    QString source;
    int sourcePort;
    QString destination;
    int destinationPort;
  };

  enum class CorrectionStatus {
    Corrected,
    PreviousFlowModel,
    SaveFailed,
    RuleRemovalPending,
    Unavailable,
    Busy
  };

  struct CorrectionResult {
    CorrectionStatus status;
    QString error;
  };

  explicit AnomalyProcessing(PacksReceiver &receiver, AutomaticRules *rules = nullptr)
      : receiver(receiver), rules(rules) {}

  void processTcp(const Settings &settings, const int &dropPorts,
                  const std::function<void(double)> &score = {},
                  const std::function<void(const TcpAlertUpdate &)> &alert = {});
  void processFlow(const Settings &settings, const std::function<void(double, int)> &score = {},
                   const std::function<void(const AlertUpdate &)> &alert = {});

  const AlertHistory &history() const { return alerts; }
  bool correctionPending() const { return correcting != AlertId::Invalid; }
  // Calls finished before returning when no asynchronous rule withdrawal is needed.
  void correct(AlertId id, std::function<void(const CorrectionResult &)> finished,
               const std::function<void()> &flowModelReloaded = {});

private:
  void removeAlert(AlertId id);
  PacksReceiver &receiver;
  AutomaticRules *rules;
  AlertHistory alerts;
  AlertId correcting = AlertId::Invalid;
};

#endif
