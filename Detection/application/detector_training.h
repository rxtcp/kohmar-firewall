#ifndef ADS_DETECTOR_TRAINING_H
#define ADS_DETECTOR_TRAINING_H

#include "../../Common/utils/background_task.h"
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
  void start(int protocol);
  void cancel();
  SaveResult stopAndSave(bool append);

private:
  TcpTrainingPort &detectors;
  int protocol = int(detection::LearnProtocol::Http);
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

class DetectionSettings : public QObject {
public:
  using Values = detection::Settings;

  explicit DetectionSettings(DetectionSettingsPort &detectors);

  Values values() const { return current; }
  int maximumFlowWindow() const { return detectors.maximumFlowWindow(); }
  bool applying() const { return applyingTask.running(); }
  void wait() { applyingTask.wait(); }
  std::optional<QString> apply(const Values &requested, std::function<void(bool)> finished);

private:
  DetectionSettingsPort &detectors;
  Values current;
  BackgroundTask applyingTask;
};

#endif
