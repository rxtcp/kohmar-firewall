#ifndef ADS_DETECTION_INPUT_H
#define ADS_DETECTION_INPUT_H

#include <array>
#include <cstddef>
#include <functional>
#include <optional>
#include <string_view>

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

struct DetectorScorers {
  // Inputs are borrowed for the synchronous call made by the packet processor.
  std::function<std::optional<double>(const TcpSequence &)> tcp;
  std::function<std::optional<FlowScore>(const FlowFeatures &)> flow;
};

#endif
