#ifndef DETECTION_TRAINING_STATE_H
#define DETECTION_TRAINING_STATE_H

#include "som_training_parameters.h"
#include "detection_input.h"

#include <optional>

struct TrainingParameters : SomTrainingParameters {
  double tcpFeedback = 2.;
};

namespace detection {

inline constexpr int minimumTcpThreshold = 6;
inline constexpr int minimumFlowWindow = 20;

enum class LearnProtocol : int { Http = 1, Https = 2, Ftp = 3, Ssh = 4, Telnet = 5, All = 6, Other = 7 };

class TrainingRecording {
public:
  bool recording() const { return active; }
  void start() { active = true; }
  void stop() { active = false; }

private:
  bool active = false;
};

enum class SampleWrite { Append, Replace };
std::optional<SampleWrite> tcpSampleWrite(int longestSequence, bool append);

struct Settings {
  int tcpDepth;
  int tcpThreshold;
  int tcpDropPorts;
  bool tcpRules;
  int flowWindow;
  int flowThreshold;
  bool flowRules;
  TrainingParameters training;

  DetectorPolicy pstPolicy() const { return {double(tcpThreshold), tcpRules}; }
  DetectorPolicy somPolicy() const { return {double(flowThreshold), flowRules}; }
  bool valid(int minTcpThreshold, int minFlowWindow, int maxFlowWindow) const;
};

class FlowModelLifecycle {
public:
  FlowModelVersion version() const { return current; }
  bool hasTrainedModel() const { return trained; }
  bool install(bool trainedCandidate);
  static bool rebuildRequired(const SomTrainingParameters &active, const SomTrainingParameters &requested,
                              bool previouslyFailed, bool referenceWindowChanges);

private:
  FlowModelVersion current = FlowModelVersion::Unknown;
  bool trained = false;
};

} // namespace detection

#endif
