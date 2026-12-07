#ifndef ADS_DETECTION_SETTINGS_H
#define ADS_DETECTION_SETTINGS_H

#include "../../Platform/qt/background_task.h"
#include "detection_port.h"

#include <functional>

class DetectionSettings : public QObject {
public:
  using Values = detection::Settings;
  enum class Rejection { Stopping, Busy, OutOfRange };

  explicit DetectionSettings(DetectionSettingsPort &detectors);

  Values values() const { return active().values; }
  detection::ActiveSettings active() const { return detectors.readSettings(); }
  int maximumFlowWindow() const { return detectors.maximumFlowWindow(); }
  bool applying() const { return applyingTask.running(); }
  void stop() {
    accepting = false;
    applyingTask.wait();
  }
  std::optional<Rejection> apply(const Values &requested,
                                 std::function<void(detection::SettingsUpdate)> finished);

private:
  DetectionSettingsPort &detectors;
  bool accepting = true;
  BackgroundTask applyingTask;
};

#endif
