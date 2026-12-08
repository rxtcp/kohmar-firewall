#include "detector_training.h"

#include <utility>

void TcpTraining::start(detection::LearnProtocol protocol) {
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
