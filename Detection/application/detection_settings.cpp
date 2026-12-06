#include "detection_settings.h"

#include <utility>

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
