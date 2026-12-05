#ifndef DETECTION_DETECTION_INPUT_H
#define DETECTION_DETECTION_INPUT_H

#include "reaction_target.h"

#include <QString>
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string_view>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

struct TcpSequence {
  std::string_view history;
  std::size_t contextLength;
  int predictor;
};

struct FlowFeatures {
  // The coefficients follow the order used in the training samples.
  std::array<double, 9> values;
  int dimension;
};

struct FlowScore {
  double anomaly;
  int winner;
};

enum class DetectorId : std::uint32_t { Pst = 1, Som = 2 };

struct DetectorPolicy {
  std::optional<double> threshold;
  bool automaticReaction = false;
};

struct DetectorOutput {
  double score;
  std::optional<int> winner{};
  std::optional<detection::ReactionTarget> target{};
  std::optional<QByteArray> feedback{};
};

struct DetectorScore {
  DetectorId detector;
  detection::ReactionSource source;
  DetectorOutput output;
  DetectorPolicy policy;
  std::variant<std::monostate, AnomalyNodeTCP, AnomalyNodeFlow> detail{};
};
Q_DECLARE_METATYPE(DetectorScore)

inline DetectorScore pstScore(const AnomalyNodeTCP &result, DetectorPolicy policy,
                              detection::TcpReactionPorts ports) {
  return {DetectorId::Pst,
          detection::ReactionSource::Tcp,
          {result.anomaly, {}, detection::reactionTarget(result, ports)},
          policy,
          result};
}

inline DetectorScore somScore(const AnomalyNodeFlow &result, DetectorPolicy policy) {
  const auto winner = result.winner >= 0 ? std::optional{result.winner} : std::nullopt;
  return {DetectorId::Som,
          detection::ReactionSource::Flow,
          {result.anomaly, winner, detection::reactionTarget(result)},
          policy,
          result};
}

class DetectorScorers {
public:
  // Inputs are borrowed for the synchronous call made by the packet processor.
  using Tcp = std::function<std::optional<double>(const TcpSequence &)>;
  using Flow = std::function<std::optional<FlowScore>(const FlowFeatures &)>;
  using ExtensionTcp = std::function<std::optional<DetectorOutput>(const TcpSequence &)>;
  using ExtensionFlow = std::function<std::optional<DetectorOutput>(const FlowFeatures &)>;
  using FeedbackWriter = std::function<std::optional<QString>(const QByteArray &)>;

  struct Additional {
    DetectorId id;
    std::variant<ExtensionTcp, ExtensionFlow> scorer;
    DetectorPolicy policy{};
    FeedbackWriter writeFeedback{};
  };

  DetectorScorers() = default;
  DetectorScorers(Tcp tcp, Flow flow) : tcp(std::move(tcp)), flow(std::move(flow)) {}

  bool registerDetector(Additional detector) {
    if (detector.id == DetectorId{} || detector.id == DetectorId::Pst || detector.id == DetectorId::Som ||
        find(detector.id) || !std::visit([](const auto &scorer) { return bool(scorer); }, detector.scorer))
      return false;
    additional.push_back(std::move(detector));
    return true;
  }

  const Additional *find(DetectorId id) const {
    const auto entry = std::find_if(additional.begin(), additional.end(),
                                    [id](const Additional &detector) { return detector.id == id; });
    return entry == additional.end() ? nullptr : &*entry;
  }

  Tcp tcp;
  Flow flow;

  template <typename Input, typename Publish>
  void scoreAdditional(const Input &input, Publish publish) const {
    constexpr bool tcpInput = std::is_same_v<Input, TcpSequence>;
    constexpr auto source = tcpInput ? detection::ReactionSource::Tcp : detection::ReactionSource::Flow;
    using Scorer = std::conditional_t<tcpInput, ExtensionTcp, ExtensionFlow>;
    for (const auto &detector : additional) {
      const auto *score = std::get_if<Scorer>(&detector.scorer);
      if (score)
        if (auto result = (*score)(input)) {
          if (!detector.writeFeedback)
            result->feedback.reset();
          publish(DetectorScore{detector.id, source, std::move(*result), detector.policy});
        }
    }
  }

private:
  std::vector<Additional> additional;
};

#endif
