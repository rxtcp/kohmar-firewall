#include "anomaly_processing.h"

#include "alert_reaction.h"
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

void AnomalyProcessing::processTcp(Settings settings, detection::TcpReactionPorts ports,
                                   const std::function<void(double)> &score,
                                   const std::function<void(const TcpAlertUpdate &)> &alert) {
  if (alerts.tcpCorrectionPending())
    return;
  for (int count = 0; count < batchLimit; ++count) {
    const auto observation = observations.takeTcpScore(settings, ports);
    if (!observation)
      break;
    if (score)
      score(observation->output.score);
    publish(*observation, [&](const AlertUpdate &update) {
      if (const auto *result = std::get_if<TcpObservation>(&observation->detail); result && alert)
        alert({update, result->source, result->destination});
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

void AnomalyProcessing::prepareCorrection(AlertId id, std::function<void(CorrectionResult)> finished,
                                          const std::function<void()> &flowModelReloaded) {
  if (!acceptingCorrections) {
    finished({CorrectionStatus::Unavailable, {}});
    return;
  }
  const auto started = alerts.startCorrection(id);
  if (started != AlertHistory::CorrectionStart::Started) {
    finished({started == AlertHistory::CorrectionStart::Busy ? CorrectionStatus::Busy
                                                             : CorrectionStatus::Unavailable,
              {}});
    return;
  }

  const auto work = alerts.correctionWork(alerts.flowCorrectionPending() ? feedback.flowVersion()
                                                                         : FlowModelVersion::Unknown);
  if (!work) {
    alerts.finishCorrection(false);
    finished({CorrectionStatus::Unavailable, {}});
    return;
  }
  using Recorded = AlertHistory::CorrectionRecorded;
  if (const auto *recorded = std::get_if<Recorded>(&*work)) {
    finished({*recorded == Recorded::PreviousFlowModel ? CorrectionStatus::PreviousFlowModel
                                                       : CorrectionStatus::Prepared,
              {},
              *recorded == Recorded::AlreadySaved});
    return;
  }
  correctionTask.start(
      this, [this, work = *work] { return saveCorrection(work); },
      [this, finished = std::move(finished), flowModelReloaded](std::optional<CorrectionResult> saved) {
        if (!acceptingCorrections)
          return;
        const auto result = saved.value_or(
            CorrectionResult{CorrectionStatus::SaveFailed,
                             detection::FeedbackError{detection::FeedbackError::Reason::Interrupted}});
        if (result.feedbackSaved)
          alerts.markCorrectionSaved();
        else
          alerts.finishCorrection(false);
        if (result.flowModel && flowModelReloaded)
          flowModelReloaded();
        finished(result);
      });
}

AnomalyProcessing::CorrectionResult
AnomalyProcessing::saveCorrection(const AlertHistory::CorrectionWork &work) {
  std::optional<detection::FlowModelReload> model;
  if (const auto *tcp = std::get_if<TcpCorrection>(&work)) {
    if (auto failure = feedback.saveTcpCorrection(*tcp))
      return {CorrectionStatus::SaveFailed, std::move(failure)};
  } else if (const auto *flow = std::get_if<FlowObservation>(&work)) {
    if (auto failure = feedback.saveFlowCorrection(*flow))
      return {CorrectionStatus::SaveFailed, std::move(failure)};
    try {
      model = feedback.reloadFlowModel();
    } catch (const std::exception &error) {
      model = detection::FlowModelReload{FlowModelVersion::Unknown, QString::fromLocal8Bit(error.what())};
    }
  } else {
    const auto &recorded = std::get<AlertHistory::DetectorFeedback>(work);
    if (auto failure = feedback.saveDetectorFeedback(recorded.detector, recorded.data))
      return {CorrectionStatus::SaveFailed, std::move(failure)};
  }
  return {CorrectionStatus::Prepared, {}, true, std::move(model)};
}

void AnomalyProcessing::stop() {
  acceptingCorrections = false;
  correctionTask.wait();
  alerts.finishCorrection(false);
}
