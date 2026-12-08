#ifndef DETECTION_REACTION_TARGET_H
#define DETECTION_REACTION_TARGET_H

#include "detector_results.h"

#include <optional>

namespace detection {

enum class ReactionSource { Tcp, Flow };
enum class TcpReactionPorts : int { Any = 1, Source = 2, Destination = 3 };

constexpr bool validTcpReactionPorts(TcpReactionPorts ports) {
  return ports == TcpReactionPorts::Any || ports == TcpReactionPorts::Source ||
         ports == TcpReactionPorts::Destination;
}

enum class ReactionDirection { Input, Output };
enum class ReactionProtocol { Any, Tcp, Udp, Icmp };

struct ReactionTarget {
  ReactionDirection direction;
  quint32 source; // IPv4 addresses in network byte order.
  quint32 destination;
  std::optional<quint16> sourcePort;
  std::optional<quint16> destinationPort;
  ReactionProtocol protocol;
};

inline std::optional<ReactionDirection> reactionDirection(ObservedDirection direction) {
  switch (direction) {
  case ObservedDirection::Input:
    return ReactionDirection::Input;
  case ObservedDirection::Output:
    return ReactionDirection::Output;
  case ObservedDirection::Unknown:
    break;
  }
  return std::nullopt;
}

inline std::optional<ReactionTarget> reactionTarget(const TcpObservation &score, TcpReactionPorts ports) {
  const auto direction = reactionDirection(score.direction);
  if (!direction)
    return std::nullopt;
  return ReactionTarget{*direction,
                        score.source.address,
                        score.destination.address,
                        ports == TcpReactionPorts::Source ? std::optional{score.source.port} : std::nullopt,
                        ports == TcpReactionPorts::Destination ? std::optional{score.destination.port}
                                                               : std::nullopt,
                        ReactionProtocol::Tcp};
}

inline std::optional<ReactionTarget> reactionTarget(const FlowObservation &score) {
  const auto direction = reactionDirection(score.target.direction);
  if (!direction)
    return std::nullopt;
  auto protocol = ReactionProtocol::Any;
  switch (score.target.protocol) {
  case IpProtocol::Tcp:
    protocol = ReactionProtocol::Tcp;
    break;
  case IpProtocol::Udp:
    protocol = ReactionProtocol::Udp;
    break;
  case IpProtocol::Icmp:
    protocol = ReactionProtocol::Icmp;
    break;
  case IpProtocol::Other:
    break;
  }
  return ReactionTarget{*direction, score.target.source, score.target.destination, {}, {}, protocol};
}

} // namespace detection

Q_DECLARE_METATYPE(detection::TcpReactionPorts)

#endif
