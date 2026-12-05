#include "detector_training.h"

#include <utility>

void TcpTraining::start(int protocol) {
  this->protocol = protocol;
  session.start();
  detectors.recordTcp(protocol, true);
}

void TcpTraining::cancel() {
  if (recording()) {
    detectors.recordTcp(protocol, false);
    detectors.clearTcpTraining();
    session.stop();
  }
}

TcpTraining::SaveResult TcpTraining::stopAndSave(bool append) {
  session.stop();
  detectors.recordTcp(protocol, false);
  const auto batch = detectors.tcpTraining(protocol);
  const auto write = detection::tcpSampleWrite(batch.longest, append);
  if (!write)
    return {SaveStatus::Insufficient, {}};

  if (auto error =
          detectors.saveTcpTraining(protocol, batch.sequences, *write == detection::SampleWrite::Append))
    return {SaveStatus::Failed, *error};
  detectors.clearTcpTraining();
  return {SaveStatus::Saved, {}};
}

void FlowTraining::start(int label) {
  session.start();
  detectors.recordFlow(label);
}

bool FlowTraining::stop() {
  session.stop();
  detectors.recordFlow(std::nullopt);
  auto batch = detectors.takeFlowTraining();
  const auto limit = detectors.maximumFlowTrainingRecords();
  for (auto &sample : batch.records) {
    if (samples.size() < limit)
      samples.push_back(std::move(sample));
    else
      batch.dropped = true;
  }
  return batch.dropped;
}

void FlowTraining::cancel() {
  if (recording()) {
    detectors.recordFlow(std::nullopt);
    detectors.clearFlowTraining();
    session.stop();
  }
}

std::optional<QString> FlowTraining::save(bool append) {
  if (auto error = detectors.saveFlowTraining(samples, append))
    return error;
  samples.clear();
  return std::nullopt;
}

DetectionSettings::DetectionSettings(DetectionSettingsPort &detectors)
    : detectors(detectors), current(detectors.readSettings()) {}

std::optional<QString> DetectionSettings::apply(const Values &requested, std::function<void(bool)> finished) {
  if (applying())
    return QObject::tr("Settings are already being applied.");
  if (!requested.valid(detection::minimumTcpThreshold, detection::minimumFlowWindow, maximumFlowWindow()))
    return QObject::tr("The requested settings are out of range.");

  if (auto error = detectors.saveSettings(requested))
    return error;

  applyingTask.start(
      this,
      [detectors = &detectors, requested] {
        detectors->applySettings(requested);
        return true;
      },
      [this, requested, finished = std::move(finished)](std::optional<bool> result) {
        if (result.value_or(false))
          current = requested;
        finished(result.value_or(false));
      });
  return std::nullopt;
}
