#ifndef ADS_ANOMALY_PROCESSING_H
#define ADS_ANOMALY_PROCESSING_H

#include "../domain/alert_history.h"
#include "../domain/detection_input.h"

#include <QObject>
#include <functional>

class AlertReaction;
class AlertProcessingPort;

class AnomalyProcessing : public QObject {
public:
  using Settings = DetectorPolicy;

  struct AlertUpdate {
    AlertHistory::AddedAlert history;
    QTime time;
    double score;
  };

  struct TcpAlertUpdate {
    AlertUpdate alert;
    quint32 source;
    int sourcePort;
    quint32 destination;
    int destinationPort;
  };

  struct DetectorAlert {
    AlertHistory::AddedAlert history;
    AlertHistory::Alert alert;
  };

  struct Observers {
    std::function<void(const DetectorScore &)> score;
    std::function<void(const DetectorAlert &)> alert;
  };

  enum class CorrectionStatus { Prepared, PreviousFlowModel, SaveFailed, Unavailable, Busy };

  struct CorrectionResult {
    CorrectionStatus status;
    QString error;
  };

  explicit AnomalyProcessing(AlertProcessingPort &detectors, AlertReaction *reaction = nullptr,
                             Observers observers = {})
      : detectors(detectors), reaction(reaction), observers(std::move(observers)) {}

  void processTcp(Settings settings, int dropPorts, const std::function<void(double)> &score = {},
                  const std::function<void(const TcpAlertUpdate &)> &alert = {});
  void processFlow(Settings settings, const std::function<void(double, int)> &score = {},
                   const std::function<void(const AlertUpdate &)> &alert = {});
  void processDetectorScores();

  const AlertHistory &history() const { return alerts; }
  bool correctionPending() const { return alerts.correctionPending(); }
  CorrectionResult prepareCorrection(AlertId id, const std::function<void()> &flowModelReloaded = {});
  void finishCorrection(bool completed) { alerts.finishCorrection(completed); }

private:
  AlertProcessingPort &detectors;
  AlertReaction *reaction;
  Observers observers;
  AlertHistory alerts;
  void publish(const DetectorScore &result, const std::function<void(const AlertUpdate &)> &alert = {});
};
Q_DECLARE_METATYPE(AnomalyProcessing::DetectorAlert)

#endif
