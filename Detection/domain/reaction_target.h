#ifndef DETECTION_REACTION_TARGET_H
#define DETECTION_REACTION_TARGET_H

#include "detector_results.h"

#include <optional>

namespace detection {

enum class ReactionSource { Tcp, Flow };
enum class TcpReactionPorts : int { Any = 1, Source = 2, Destination = 3 };

struct ReactionTarget {
  unsigned direction;
  quint32 source; // IPv4 addresses in network byte order.
  quint32 destination;
  std::optional<quint16> sourcePort;
  std::optional<quint16> destinationPort;
  unsigned protocol;
};

inline std::optional<ReactionTarget> reactionTarget(const AnomalyNodeTCP &score, TcpReactionPorts ports) {
  if (!score.direction)
    return std::nullopt;
  const int selected = ports == TcpReactionPorts::Source        ? score.src_port
                       : ports == TcpReactionPorts::Destination ? score.dest_port
                                                                : -1;
  if (selected < -1 || selected > 65535)
    return std::nullopt;
  const auto port = selected < 0 ? std::nullopt : std::optional<quint16>(selected);
  return ReactionTarget{score.direction,
                        score.src_ip,
                        score.dest_ip,
                        ports == TcpReactionPorts::Source ? port : std::nullopt,
                        ports == TcpReactionPorts::Destination ? port : std::nullopt,
                        1};
}

inline std::optional<ReactionTarget> reactionTarget(const AnomalyNodeFlow &score) {
  if (!score.target.direction)
    return std::nullopt;
  return ReactionTarget{score.target.direction, score.target.source, score.target.destination, {}, {},
                        score.target.protocol};
}

} // namespace detection

#endif
