#include "training_state.h"

namespace detection {

std::optional<SampleWrite> tcpSampleWrite(int longestSequence, bool append) {
  if (longestSequence < (append ? 1 : 2))
    return std::nullopt;
  return append ? SampleWrite::Append : SampleWrite::Replace;
}

bool Settings::valid(int minTcpThreshold, int minFlowWindow, int maxFlowWindow) const {
  const auto inRange = [](auto value, auto min, auto max) { return value >= min && value <= max; };
  return inRange(tcpDepth, 2, 6) && inRange(tcpThreshold, minTcpThreshold, 100) &&
         inRange(tcpDropPorts, 1, 3) && inRange(flowWindow, minFlowWindow, maxFlowWindow) &&
         inRange(flowThreshold, 0, 100) && inRange(training.tcpFeedback, 0., 99.99) &&
         inRange(training.somIterations, 20, 1000) && inRange(training.somRadius, 1, 99) &&
         inRange(training.somRate, .01, 1.);
}

bool FlowModelLifecycle::install(bool trainedCandidate) {
  if (!trainedCandidate && trained)
    return false;
  trained = trainedCandidate;
  current = static_cast<FlowModelVersion>(quint64(current) + 1);
  return true;
}

bool FlowModelLifecycle::rebuildRequired(const SomTrainingParameters &active,
                                         const SomTrainingParameters &requested, bool previouslyFailed,
                                         bool referenceWindowChanges) {
  return previouslyFailed || referenceWindowChanges || active.somIterations != requested.somIterations ||
         active.somRadius != requested.somRadius || active.somRate != requested.somRate;
}

} // namespace detection
