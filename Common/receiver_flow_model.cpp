#include "packsreceiver.h"
#include "ads_paths.h"

PacksReceiver::PreparedFlowModel
PacksReceiver::FlowModelState::prepare(int window, const TrainingParameters &parameters) {
  PreparedFlowModel result{nullptr, {}, 0, 9};
  auto loaded =
      SampleSom::loadFromFile(AdsPaths::file("flow.samples"), &result.error, &result.referenceWindow);
  std::vector<std::unique_ptr<SampleSom>> samples;
  samples.reserve(loaded.size());
  for (auto *sample : loaded)
    samples.emplace_back(sample);
  if (!loaded.isEmpty()) {
    result.dimension = loaded.first()->getDimension();
    if (result.dimension != 8 && result.dimension != 9) {
      result.error = "flow.samples: expected eight or nine features";
      result.dimension = 9;
    }
  }
  const int reference = result.referenceWindow > 0 ? result.referenceWindow : window;
  result.map = std::make_unique<SelfOrganizedMap>(15, 15, result.dimension, parameters.somIterations,
                                                  parameters.somRadius, 1., parameters.somRate,
                                                  SelfOrganizedMap::flowScales(result.dimension, reference));
  if (result.error.isEmpty())
    result.map->learn(&loaded);
  else
    result.referenceWindow = window;
  return result;
}

bool PacksReceiver::FlowModelState::rebuildRequired(const TrainingParameters &active,
                                                    const TrainingParameters &requested,
                                                    bool windowChanged) const {
  return detection::FlowModelLifecycle::rebuildRequired(active, requested, !error.isEmpty(),
                                                        windowChanged && referenceWindow == 0);
}

FlowScore PacksReceiver::FlowModelState::score(const SampleSom &sample) const {
  FlowScore result{0., -1};
  result.anomaly = map->score(&sample, &result.winner);
  return result;
}

int PacksReceiver::sampleReferenceWindow() const {
  std::lock_guard<std::mutex> lock(processingMutex);
  const auto model = flowState.metadata();
  return model.referenceWindow > 0 ? model.referenceWindow : flow_packs_max_count;
}

QString PacksReceiver::flowModelError() const {
  std::lock_guard<std::mutex> lock(processingMutex);
  return flowState.failure();
}

std::shared_ptr<const SelfOrganizedMap> PacksReceiver::flowModel() const { return flowModelSnapshot().map; }

PacksReceiver::FlowModelSnapshot PacksReceiver::flowModelSnapshot() const {
  std::lock_guard<std::mutex> lock(processingMutex);
  return flowState.snapshot();
}

FlowModelVersion PacksReceiver::currentFlowModelVersion() {
  std::lock_guard<std::mutex> lock(processingMutex);
  return flowState.metadata().version;
}

void PacksReceiver::reloadFlowModel() {
  TrainingParameters parameters;
  int window;
  {
    std::lock_guard<std::mutex> lock(processingMutex);
    parameters = training;
    window = flow_packs_max_count;
  }
  auto model = FlowModelState::prepare(window, parameters);
  std::lock_guard<std::mutex> lock(processingMutex);
  if (installFlowModel(std::move(model)))
    resetFlowBoundary();
}

bool PacksReceiver::FlowModelState::install(PreparedFlowModel model) {
  error = std::move(model.error);
  auto next = lifecycle;
  if (!next.install(error.isEmpty()))
    return false;
  map = std::move(model.map);
  referenceWindow = model.referenceWindow;
  dimension = model.dimension;
  lifecycle = next;
  return true;
}

bool PacksReceiver::installFlowModel(PreparedFlowModel model) {
  if (!flowState.install(std::move(model)))
    return false;
  // Queued scores may still generate rules when the window reads them.
  results.clearFlow();
  return true;
}
