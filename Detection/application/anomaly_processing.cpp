#include "anomaly_processing.h"

#include "alert_reaction.h"
#include "../../Common/utils/background_task.h"
#include "detection_port.h"

namespace {
constexpr int batchLimit = 64;
}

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
  for (int count = 0; count < batchLimit; ++count) {
    const auto observation = detectors.takeTcpScore();
    if (!observation)
      break;
    const auto &result = *observation;
    if (score)
      score(result.anomaly);
    const auto publication = pstScore(result, settings, static_cast<detection::TcpReactionPorts>(dropPorts));
    publish(publication, [&](const AlertUpdate &update) {
      if (alert)
        alert({update, result.src_ip, result.src_port, result.dest_ip, result.dest_port});
    });
  }
}

void AnomalyProcessing::processFlow(Settings settings, const std::function<void(double, int)> &score,
                                    const std::function<void(const AlertUpdate &)> &alert) {
  if (alerts.flowCorrectionPending())
    return;
  for (int count = 0; count < batchLimit; ++count) {
    const auto observation = detectors.takeFlowScore();
    if (!observation)
      break;
    if (score)
      score(observation->anomaly, observation->winner);
    publish(somScore(*observation, settings), alert);
  }
}

void AnomalyProcessing::processDetectorScores() {
  if (alerts.extensionCorrectionPending())
    return;
  for (int count = 0; count < batchLimit; ++count) {
    const auto observation = detectors.takeDetectorScore();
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

  const auto work = alerts.correctionWork(alerts.flowCorrectionPending() ? detectors.flowVersion()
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
    const bool saved = runResponsive([this, result = *tcp] { return detectors.saveTcpCorrection(result); });
    if (!saved) {
      alerts.finishCorrection(false);
      return {CorrectionStatus::SaveFailed, {}};
    }
    alerts.markCorrectionSaved();
  } else if (const auto *flow = std::get_if<AnomalyNodeFlow>(&*work)) {
    const int referenceWindow = detectors.referenceWindow();
    auto error = runResponsive([this, referenceWindow, result = *flow] {
      return detectors.saveFlowCorrection(result, referenceWindow);
    });
    if (error) {
      alerts.finishCorrection(false);
      return {CorrectionStatus::SaveFailed, *error};
    }
    alerts.markCorrectionSaved();
    runResponsive([this] { detectors.reloadFlowModel(); });
    if (flowModelReloaded)
      flowModelReloaded();
  } else if (const auto *feedback = std::get_if<AlertHistory::DetectorFeedback>(&*work)) {
    const auto error = runResponsive([this, feedback = *feedback] {
      return detectors.saveDetectorFeedback(feedback.detector, feedback.data);
    });
    if (error) {
      alerts.finishCorrection(false);
      return {CorrectionStatus::SaveFailed, *error};
    }
    alerts.markCorrectionSaved();
  }

  return {CorrectionStatus::Prepared, {}};
}
