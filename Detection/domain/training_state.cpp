#include "training_state.h"

namespace detection {

TcpPredictor predictorForTraining(LearnProtocol protocol) {
  switch (protocol) {
  case LearnProtocol::Http:
    return TcpPredictor::Http;
  case LearnProtocol::Https:
    return TcpPredictor::Https;
  case LearnProtocol::Ftp:
    return TcpPredictor::Ftp;
  case LearnProtocol::Ssh:
    return TcpPredictor::Ssh;
  case LearnProtocol::Telnet:
    return TcpPredictor::Telnet;
  case LearnProtocol::Other:
    return TcpPredictor::Common;
  case LearnProtocol::All:
    break;
  }
  return TcpPredictor::Unknown;
}

std::optional<SampleWrite> tcpSampleWrite(int longestSequence, bool append) {
  if (longestSequence < (append ? 1 : 2))
    return std::nullopt;
  return append ? SampleWrite::Append : SampleWrite::Replace;
}

bool Settings::valid(int minTcpThreshold, int minFlowWindow, int maxFlowWindow) const {
  return tcpDepthRange.contains(tcpDepth) && SettingRange<int>{minTcpThreshold, 100}.contains(tcpThreshold) &&
         validTcpReactionPorts(tcpDropPorts) &&
         SettingRange<int>{minFlowWindow, maxFlowWindow}.contains(flowWindow) &&
         flowThresholdRange.contains(flowThreshold) && tcpFeedbackRange.contains(training.tcpFeedback) &&
         somIterationsRange.contains(training.somIterations) && somRadiusRange.contains(training.somRadius) &&
         somRateRange.contains(training.somRate);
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
