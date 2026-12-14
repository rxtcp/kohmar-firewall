#ifndef DETECTION_DETECTION_INPUT_H
#define DETECTION_DETECTION_INPUT_H

#include "reaction_target.h"

#include <QString>
#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#ifndef Q_MOC_RUN
#include <span>
#endif
#include <string_view>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

struct TcpSequence {
  std::string_view history;
  std::size_t contextLength;
  detection::TcpPredictor predictor;
};

class FlowFeatures {
public:
  enum class Layout { Legacy, WithPacketRate };

  FlowFeatures(std::array<double, 9> values, Layout layout) : values(values), layout(layout) {}

  // Coefficients follow the order used in the training samples.
  std::span<const double> coefficients() const {
    return std::span(values).first(layout == Layout::WithPacketRate ? 9 : 8);
  }

private:
  std::array<double, 9> values;
  Layout layout;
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
  std::variant<std::monostate, TcpObservation, FlowObservation> detail{};
};
Q_DECLARE_METATYPE(DetectorScore)

namespace detection {
inline bool scoreHasThreshold(const DetectorScore &score) {
  return score.policy.threshold && std::isfinite(*score.policy.threshold) &&
         std::isfinite(score.output.score);
}

inline bool scoreTriggersAlert(const DetectorScore &score) {
  return scoreHasThreshold(score) && score.output.score >= *score.policy.threshold;
}
} // namespace detection

#endif
