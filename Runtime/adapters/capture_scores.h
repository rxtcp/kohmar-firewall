#ifndef ADS_CAPTURE_SCORES_H
#define ADS_CAPTURE_SCORES_H

#include "../../Detection/domain/detection_input.h"

inline DetectorScore tcpDetectorScore(TcpObservation result, DetectorPolicy policy,
                                      detection::TcpReactionPorts ports) {
  return {DetectorId::Pst,
          detection::ReactionSource::Tcp,
          {result.anomaly, {}, detection::reactionTarget(result, ports)},
          policy,
          std::move(result)};
}

inline DetectorScore flowDetectorScore(FlowObservation result, DetectorPolicy policy) {
  const auto winner = result.winner >= 0 ? std::optional{result.winner} : std::nullopt;
  return {DetectorId::Som,
          detection::ReactionSource::Flow,
          {result.anomaly, winner, detection::reactionTarget(result)},
          policy,
          std::move(result)};
}
#endif
