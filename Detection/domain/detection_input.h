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
  std::variant<std::monostate, TcpObservation, FlowObservation> detail{};
};
Q_DECLARE_METATYPE(DetectorScore)

#endif
