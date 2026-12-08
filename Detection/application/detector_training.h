#ifndef ADS_DETECTOR_TRAINING_H
#define ADS_DETECTOR_TRAINING_H

#include "detection_port.h"

#include <functional>

class TcpTraining {
public:
  enum class SaveStatus { Saved, Insufficient, Failed };
  struct SaveResult {
    SaveStatus status;
    QString error;
  };

  explicit TcpTraining(TcpTrainingPort &detectors) : detectors(detectors) {}
  ~TcpTraining() { cancel(); }
  TcpTraining(const TcpTraining &) = delete;
  TcpTraining &operator=(const TcpTraining &) = delete;

  bool recording() const { return session.recording(); }
  void start(detection::LearnProtocol protocol);
  void cancel();
  SaveResult stopAndSave(bool append);

private:
  TcpTrainingPort &detectors;
  detection::LearnProtocol protocol = detection::LearnProtocol::Http;
  detection::TrainingRecording session;
};

class FlowTraining {
public:
  explicit FlowTraining(FlowTrainingPort &detectors) : detectors(detectors) {}
  ~FlowTraining() { cancel(); }
  FlowTraining(const FlowTraining &) = delete;
  FlowTraining &operator=(const FlowTraining &) = delete;

  bool recording() const { return session.recording(); }
  void start(int label);
  bool stop();
  void cancel();
  std::optional<QString> save(bool append);

private:
  FlowTrainingPort &detectors;
  std::vector<detection::FlowTrainingRecord> samples;
  detection::TrainingRecording session;
};

#endif
