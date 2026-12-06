#include "anomaly_processing.h"

#include "alert_reaction.h"
#include "../../Common/utils/background_task.h"
#include "detection_port.h"

namespace {
constexpr int batchLimit = 64;
}

AnomalyProcessing::AnomalyProcessing(AlertProcessingPort &detectors, AlertReaction *reaction,
                                     Observers observers)
    : observations(detectors), feedback(detectors), reaction(reaction), observers(std::move(observers)) {}

void AnomalyProcessing::publish(const DetectorScore &result,
                                const std::function<void(const AlertUpdate &)> &alert) {
  if (observers.score)
    observers.score(result);
  const auto registeredAt = QTime::currentTime();
  const auto added = alerts.observe(result, registeredAt);
  if (!added)
    return;
  if (reaction && added->evicted)
    reaction->forget(*added->evicted);
  const auto event = DetectorAlert{*added, *alerts.find(added->id)};
  if (alert)
    alert({*added, registeredAt, result.output.score});
  if (observers.alert)
    observers.alert(event);
  if (reaction && result.policy.automaticReaction && result.output.target && alerts.find(added->id))
    reaction->request(added->id, *result.output.target, result.source);
}

void AnomalyProcessing::processTcp(Settings settings, int dropPorts, const std::function<void(double)> &score,
                                   const std::function<void(const TcpAlertUpdate &)> &alert) {
  if (alerts.tcpCorrectionPending())
    return;
  const auto ports = static_cast<detection::TcpReactionPorts>(dropPorts);
  for (int count = 0; count < batchLimit; ++count) {
    const auto observation = observations.takeTcpScore(settings, ports);
    if (!observation)
      break;
    if (score)
      score(observation->output.score);
    publish(*observation, [&](const AlertUpdate &update) {
      if (const auto *result = std::get_if<TcpObservation>(&observation->detail); result && alert)
        alert({update, result->src_ip, result->src_port, result->dest_ip, result->dest_port});
    });
  }
}

void AnomalyProcessing::processFlow(Settings settings, const std::function<void(double, int)> &score,
                                    const std::function<void(const AlertUpdate &)> &alert) {
  if (alerts.flowCorrectionPending())
    return;
  for (int count = 0; count < batchLimit; ++count) {
    const auto observation = observations.takeFlowScore(settings);
    if (!observation)
      break;
    if (score)
      score(observation->output.score, observation->output.winner.value_or(-1));
    publish(*observation, alert);
  }
}

void AnomalyProcessing::processDetectorScores() {
  if (alerts.extensionCorrectionPending())
    return;
  for (int count = 0; count < batchLimit; ++count) {
    const auto observation = observations.takeDetectorScore();
    if (!observation)
      break;
    publish(*observation);
  }
}

AnomalyProcessing::CorrectionResult
AnomalyProcessing::prepareCorrection(AlertId id, const std::function<void()> &flowModelReloaded) {
  const auto started = alerts.startCorrection(id);
  if (started == AlertHistory::CorrectionStart::Busy)
    return {CorrectionStatus::Busy, {}};
  if (started == AlertHistory::CorrectionStart::Unavailable)
    return {CorrectionStatus::Unavailable, {}};

  const auto work = alerts.correctionWork(alerts.flowCorrectionPending() ? feedback.flowVersion()
                                                                         : FlowModelVersion::Unknown);
  if (!work) {
    alerts.finishCorrection(false);
    return {CorrectionStatus::Unavailable, {}};
  }
  using Recorded = AlertHistory::CorrectionRecorded;
  if (const auto *recorded = std::get_if<Recorded>(&*work))
    return {*recorded == Recorded::PreviousFlowModel ? CorrectionStatus::PreviousFlowModel
                                                     : CorrectionStatus::Prepared,
            {}};
  if (const auto *tcp = std::get_if<TcpCorrection>(&*work)) {
    const bool saved = runResponsive([this, result = *tcp] { return feedback.saveTcpCorrection(result); });
    if (!saved) {
      alerts.finishCorrection(false);
      return {CorrectionStatus::SaveFailed, {}};
    }
    alerts.markCorrectionSaved();
  } else if (const auto *flow = std::get_if<FlowObservation>(&*work)) {
    const int referenceWindow = feedback.referenceWindow();
    auto error = runResponsive([this, referenceWindow, result = *flow] {
      return feedback.saveFlowCorrection(result, referenceWindow);
    });
    if (error) {
      alerts.finishCorrection(false);
      return {CorrectionStatus::SaveFailed, *error};
    }
    alerts.markCorrectionSaved();
    runResponsive([this] { feedback.reloadFlowModel(); });
    if (flowModelReloaded)
      flowModelReloaded();
  } else if (const auto *recorded = std::get_if<AlertHistory::DetectorFeedback>(&*work)) {
    const auto error = runResponsive([this, recorded = *recorded] {
      return feedback.saveDetectorFeedback(recorded.detector, recorded.data);
    });
    if (error) {
      alerts.finishCorrection(false);
      return {CorrectionStatus::SaveFailed, *error};
    }
    alerts.markCorrectionSaved();
  }

  return {CorrectionStatus::Prepared, {}};
}
