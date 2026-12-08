#include "packet_receiver_impl.h"
#include "../SOM/som_sample_file.h"

#include <QLockFile>

PacketReceiver::Impl::PreparedFlowModel
PacketReceiver::Impl::FlowModelState::prepare(const QString &path, int window,
                                              const TrainingParameters &parameters) {
  PreparedFlowModel result{nullptr, {}, 0, 9};
  auto loaded = loadSomSamples(path, &result.error, &result.referenceWindow);
  if (!loaded.isEmpty()) {
    result.dimension = loaded.first().getDimension();
    if (result.dimension != 8 && result.dimension != 9) {
      result.error = "flow.samples: expected eight or nine features";
      result.dimension = 9;
    }
  }
  const int reference = result.referenceWindow > 0 ? result.referenceWindow : window;
  result.map = std::make_shared<SelfOrganizedMap>(15, 15, result.dimension, parameters.somIterations,
                                                  parameters.somRadius, 1., parameters.somRate,
                                                  SelfOrganizedMap::flowScales(result.dimension, reference));
  if (result.error.isEmpty() && !result.map->learn(loaded))
    result.error = QStringLiteral("flow.samples exceeds the SOM training work budget");
  if (!result.error.isEmpty())
    result.referenceWindow = window;
  return result;
}

bool PacketReceiver::Impl::FlowModelState::rebuildRequired(const TrainingParameters &active,
                                                           const TrainingParameters &requested,
                                                           bool windowChanged) const {
  return detection::FlowModelLifecycle::rebuildRequired(active, requested, !error.isEmpty(),
                                                        windowChanged && referenceWindow == 0);
}

std::optional<FlowScore> PacketReceiver::Impl::FlowModelState::score(const SomTrainingSample &sample) const {
  const auto result = map->score(sample);
  if (!result)
    return std::nullopt;
  return FlowScore{result->anomaly, result->match.index};
}

int PacketReceiver::Impl::sampleReferenceWindow() const {
  std::lock_guard<std::mutex> lock(processingMutex);
  const auto model = flowState.metadata();
  return model.referenceWindow > 0 ? model.referenceWindow : flow_packs_max_count;
}

QString PacketReceiver::Impl::flowModelError() const {
  std::lock_guard<std::mutex> lock(processingMutex);
  return flowState.failure();
}

std::shared_ptr<const SelfOrganizedMap> PacketReceiver::Impl::flowModel() const {
  return flowModelSnapshot().map;
}

PacketReceiver::Impl::FlowModelSnapshot PacketReceiver::Impl::flowModelSnapshot() const {
  std::lock_guard<std::mutex> lock(processingMutex);
  return flowState.snapshot(settingsLocked());
}

detection::Settings PacketReceiver::Impl::settingsLocked() const {
  return {states_count,         tcp_anomaly_limit,  tcp_drop_ports,      tcp_generate_rules,
          flow_packs_max_count, flow_anomaly_limit, flow_generate_rules, training};
}

detection::ActiveSettings PacketReceiver::Impl::activeSettings() const {
  std::lock_guard lock(processingMutex);
  return {settingsLocked(), flowState.metadata().version};
}

FlowModelVersion PacketReceiver::Impl::currentFlowModelVersion() {
  std::lock_guard<std::mutex> lock(processingMutex);
  return flowState.metadata().version;
}

detection::FlowModelReload PacketReceiver::Impl::reloadFlowModel() {
  std::lock_guard update(flowModelUpdates);
  const auto path = dataFiles.value("flow.samples");
  QLockFile samplesLock(path + ".lock");
  if (!samplesLock.tryLock(0)) {
    std::lock_guard lock(processingMutex);
    flowState.recordFailure(tr("The SOM training file is in use."));
    return {flowState.metadata().version, flowState.failure()};
  }
  TrainingParameters parameters;
  int window;
  {
    std::lock_guard<std::mutex> lock(processingMutex);
    parameters = training;
    window = flow_packs_max_count;
  }
  auto model = FlowModelState::prepare(path, window, parameters);
  std::lock_guard<std::mutex> lock(processingMutex);
  if (installFlowModel(std::move(model)))
    resetFlowBoundary();
  return {flowState.metadata().version, flowState.failure()};
}

void PacketReceiver::Impl::applySettings(int depth, int window, const TrainingParameters &parameters) {
  std::lock_guard update(flowModelUpdates);
  auto requested = activeSettings().values;
  requested.tcpDepth = std::clamp(depth, 2, 6);
  requested.flowWindow = std::clamp(window, minimumFlowWindow, SomTrainingSample::maximumWindow);
  requested.training = parameters;
  applySettingsLocked(requested, {});
}

detection::SettingsUpdate PacketReceiver::Impl::applySettings(
    const detection::Settings &settings,
    const std::function<std::optional<detection::SettingsWriteError>()> &save) {
  std::lock_guard update(flowModelUpdates);
  return applySettingsLocked(settings, save);
}

detection::SettingsUpdate PacketReceiver::Impl::applySettingsLocked(
    const detection::Settings &requested,
    const std::function<std::optional<detection::SettingsWriteError>()> &save) {
  using Failure = detection::SettingsUpdate::Failure;
  const auto current = activeSettings();
  bool rebuild;
  {
    std::lock_guard lock(processingMutex);
    rebuild = flowState.rebuildRequired(current.values.training, requested.training,
                                        current.values.flowWindow != requested.flowWindow);
  }
  std::optional<PreparedFlowModel> model;
  const auto path = dataFiles.value("flow.samples");
  QLockFile samplesLock(path + ".lock");
  if (rebuild) {
    if (!samplesLock.tryLock(0))
      return {current.modelVersion, Failure::TrainingFileBusy, {}, path};
    model = FlowModelState::prepare(path, requested.flowWindow, requested.training);
    if (!model->error.isEmpty()) {
      std::lock_guard lock(processingMutex);
      flowState.recordFailure(model->error);
      return {current.modelVersion, Failure::ModelPreparationFailed, model->error};
    }
  }
  if (save) {
    if (auto error = save())
      return {current.modelVersion, Failure::SaveFailed, std::move(error->detail), std::move(error->path)};
  }

  std::lock_guard lock(processingMutex);
  if (flow_packs_max_count != requested.flowWindow)
    resetFlowBoundary();
  states_count = requested.tcpDepth;
  tcp_anomaly_limit = requested.tcpThreshold;
  tcp_drop_ports = requested.tcpDropPorts;
  tcp_generate_rules = requested.tcpRules;
  flow_packs_max_count = requested.flowWindow;
  flow_anomaly_limit = requested.flowThreshold;
  flow_generate_rules = requested.flowRules;
  training = requested.training;
  for (auto &predictor : tcpModels.predictors)
    predictor.setRetrainCoefficient(training.tcpFeedback);
  if (model && installFlowModel(std::move(*model)))
    resetFlowBoundary();
  return {flowState.metadata().version, {}};
}

detection::FeedbackFailure
PacketReceiver::Impl::saveFlowSamples(const QList<SomTrainingSample> &samples, bool append,
                                      std::optional<FlowModelVersion> correctionVersion) {
  using Error = detection::FeedbackError;
  std::lock_guard update(flowModelUpdates);
  const auto path = dataFiles.value("flow.samples");
  if (correctionVersion && *correctionVersion != FlowModelVersion::Unknown &&
      *correctionVersion != currentFlowModelVersion())
    return Error{Error::Reason::PreviousFlowModel, {}, path};
  QString error;
  if (saveSomSamples(path, samples, sampleReferenceWindow(), append, correctionVersion.has_value(), error))
    return std::nullopt;
  return Error{Error::Reason::WriteFailed, std::move(error), path};
}

bool PacketReceiver::Impl::FlowModelState::install(PreparedFlowModel model) {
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

bool PacketReceiver::Impl::installFlowModel(PreparedFlowModel model) {
  if (!flowState.install(std::move(model)))
    return false;
  // Queued scores may still generate rules when the window reads them.
  results.clearFlow();
  return true;
}
