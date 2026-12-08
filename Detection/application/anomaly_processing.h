#ifndef ADS_ANOMALY_PROCESSING_H
#define ADS_ANOMALY_PROCESSING_H

#include "../domain/training_state.h"

#include "../domain/alert_history.h"
#include "../domain/detection_input.h"
#include "../../Platform/qt/background_task.h"

#include <QObject>
#include <functional>

class AlertReaction;
class AlertProcessingPort;
class AlertObservations;
class AlertFeedback;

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
    detection::Ipv4Endpoint source;
    detection::Ipv4Endpoint destination;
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
    detection::FeedbackFailure error;
    bool feedbackSaved = false;
    std::optional<detection::FlowModelReload> flowModel = std::nullopt;
  };

  explicit AnomalyProcessing(AlertProcessingPort &detectors, AlertReaction *reaction = nullptr,
                             Observers observers = {});

  void processTcp(Settings settings, detection::TcpReactionPorts ports,
                  const std::function<void(double)> &score = {},
                  const std::function<void(const TcpAlertUpdate &)> &alert = {});
  void processFlow(Settings settings, const std::function<void(double, int)> &score = {},
                   const std::function<void(const AlertUpdate &)> &alert = {});
  void processDetectorScores();

  const AlertHistory &history() const { return alerts; }
  bool correctionPending() const { return alerts.correctionPending(); }
  void prepareCorrection(AlertId id, std::function<void(CorrectionResult)> finished,
                         const std::function<void()> &flowModelReloaded = {});
  void finishCorrection(bool completed) { alerts.finishCorrection(completed); }
  void stop();

private:
  AlertObservations &observations;
  AlertFeedback &feedback;
  AlertReaction *reaction;
  Observers observers;
  AlertHistory alerts;
  bool acceptingCorrections = true;
  BackgroundTask correctionTask;
  CorrectionResult saveCorrection(const AlertHistory::CorrectionWork &work);
  void publish(const DetectorScore &result, const std::function<void(const AlertUpdate &)> &alert = {});
};
Q_DECLARE_METATYPE(AnomalyProcessing::DetectorAlert)

#endif
