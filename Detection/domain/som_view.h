#ifndef DETECTION_SOM_VIEW_H
#define DETECTION_SOM_VIEW_H

#include "detector_results.h"
#include "training_state.h"

#include <optional>
#include <vector>

namespace detection {
struct SomMap {
  FlowModelVersion version = FlowModelVersion::Unknown;
  int rows = 0;
  int columns = 0;
  std::vector<double> cells;
  std::optional<int> winner;
  Settings settings{};
};

struct SomCellDetails {
  FlowModelVersion version;
  double score;
  std::vector<double> weights;
};
} // namespace detection

#endif
