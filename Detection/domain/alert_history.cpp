#include "alert_history.h"

#include <algorithm>
#include <cmath>
#include <utility>

bool AlertHistory::Alert::canCorrect() const {
  return !std::holds_alternative<std::monostate>(result.detail) || result.output.feedback.has_value();
}

std::optional<AlertHistory::AddedAlert> AlertHistory::observe(const DetectorScore &result, QTime observedAt) {
  if (!result.policy.threshold || !std::isfinite(*result.policy.threshold) ||
      !std::isfinite(result.output.score) || result.output.score < *result.policy.threshold)
    return std::nullopt;
  AddedAlert added{static_cast<AlertId>(nextId++), std::nullopt};
  auto &detector = byDetector[result.detector];
  if (detector.size() >= limit) {
    added.evicted = detector.front();
    entries.erase(detector.front());
    detector.pop_front();
  }
  detector.push_back(added.id);
  entries.emplace(added.id, Alert{added.id, result, observedAt});
  return added;
}

const AlertHistory::Alert *AlertHistory::find(AlertId id) const {
  const auto found = entries.find(id);
  return found == entries.end() ? nullptr : &found->second;
}

std::vector<AlertHistory::Alert> AlertHistory::forDetector(DetectorId detector) const {
  std::vector<Alert> result;
  const auto found = byDetector.find(detector);
  if (found != byDetector.end()) {
    result.reserve(found->second.size());
    for (const auto id : found->second)
      result.push_back(entries.at(id));
  }
  return result;
}

bool AlertHistory::tcpCorrectionPending() const {
  const auto *alert = find(correcting);
  return alert && std::holds_alternative<TcpObservation>(alert->result.detail);
}

bool AlertHistory::flowCorrectionPending() const {
  const auto *alert = find(correcting);
  return alert && std::holds_alternative<FlowObservation>(alert->result.detail);
}

bool AlertHistory::extensionCorrectionPending() const {
  const auto *alert = find(correcting);
  return alert && std::holds_alternative<std::monostate>(alert->result.detail);
}

AlertHistory::CorrectionStart AlertHistory::startCorrection(AlertId id) {
  if (correctionPending())
    return CorrectionStart::Busy;
  const auto *alert = find(id);
  if (!alert || !alert->canCorrect())
    return CorrectionStart::Unavailable;
  correcting = id;
  return CorrectionStart::Started;
}

std::optional<AlertHistory::CorrectionWork>
AlertHistory::correctionWork(FlowModelVersion currentFlowModel) const {
  const auto *alert = find(correcting);
  if (!alert)
    return std::nullopt;
  if (alert->correction == CorrectionPhase::Saved)
    return CorrectionRecorded::AlreadySaved;
  const auto &result = alert->result;
  if (const auto *tcp = std::get_if<TcpObservation>(&result.detail))
    return TcpCorrection{tcp->states, tcp->predictor, tcp->context};
  if (const auto *flow = std::get_if<FlowObservation>(&result.detail)) {
    if (flow->modelVersion != FlowModelVersion::Unknown && flow->modelVersion != currentFlowModel)
      return CorrectionRecorded::PreviousFlowModel;
    return *flow;
  }
  if (result.output.feedback)
    return DetectorFeedback{result.detector, *result.output.feedback};
  return std::nullopt;
}

void AlertHistory::markCorrectionSaved() {
  const auto found = entries.find(correcting);
  if (found != entries.end())
    found->second.correction = CorrectionPhase::Saved;
}

void AlertHistory::finishCorrection(bool corrected) {
  const auto id = std::exchange(correcting, AlertId::Invalid);
  const auto found = entries.find(id);
  if (!corrected || found == entries.end())
    return;
  auto &detector = byDetector.at(found->second.result.detector);
  detector.erase(std::find(detector.begin(), detector.end(), id));
  entries.erase(found);
}
