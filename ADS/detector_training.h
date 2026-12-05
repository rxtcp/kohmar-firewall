#ifndef ADS_DETECTOR_TRAINING_H
#define ADS_DETECTOR_TRAINING_H

#include "../Common/packsreceiver.h"
#include "background_task.h"

#include <functional>

class TcpTraining {
public:
  enum class SaveStatus { Saved, Insufficient, Failed };
  struct SaveResult {
    SaveStatus status;
    QString error;
  };

  explicit TcpTraining(PacksReceiver &receiver) : receiver(receiver) {}
  ~TcpTraining() { cancel(); }
  TcpTraining(const TcpTraining &) = delete;
  TcpTraining &operator=(const TcpTraining &) = delete;

  bool recording() const { return active; }
  void start(int protocol);
  void cancel();
  SaveResult stopAndSave(bool append);

private:
  PacksReceiver &receiver;
  int protocol = LEARN_HTTP;
  bool active = false;
};

class FlowTraining {
public:
  explicit FlowTraining(PacksReceiver &receiver) : receiver(receiver) {}
  ~FlowTraining() { cancel(); }
  FlowTraining(const FlowTraining &) = delete;
  FlowTraining &operator=(const FlowTraining &) = delete;

  bool recording() const { return active; }
  void start(int label);
  bool stop();
  void cancel();
  std::optional<QString> save(bool append);

private:
  PacksReceiver &receiver;
  std::vector<std::unique_ptr<SampleSom>> samples;
  bool active = false;
};

class DetectionSettings : public QObject {
public:
  struct Values {
    int tcpDepth;
    int tcpThreshold;
    int tcpDropPorts;
    bool tcpRules;
    int flowWindow;
    int flowThreshold;
    bool flowRules;
    TrainingParameters training;
  };

  explicit DetectionSettings(PacksReceiver &receiver);

  const Values &values() const { return current; }
  UnixSemaphore &guard() { return settingsGuard; }
  bool applying() const { return applyingTask.running(); }
  void wait() { applyingTask.wait(); }
  std::optional<QString> apply(const Values &requested, std::function<void(bool)> finished);

private:
  PacksReceiver &receiver;
  Values current;
  UnixSemaphore settingsGuard;
  BackgroundTask applyingTask;
};

void reloadFlowModel(PacksReceiver &receiver);

#endif
