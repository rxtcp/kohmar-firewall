#include "detection_settings.h"

#include <utility>

DetectionSettings::DetectionSettings(DetectionSettingsPort &detectors) : detectors(detectors) {}

std::optional<DetectionSettings::Rejection>
DetectionSettings::apply(const Values &requested, std::function<void(detection::SettingsUpdate)> finished) {
  if (!accepting)
    return Rejection::Stopping;
  if (applying())
    return Rejection::Busy;
  if (!requested.valid(detection::minimumTcpThreshold, detection::minimumFlowWindow, maximumFlowWindow()))
    return Rejection::OutOfRange;

  applyingTask.start(
      this, [detectors = &detectors, requested] { return detectors->applySettings(requested); },
      [this, finished = std::move(finished)](std::optional<detection::SettingsUpdate> result) {
        if (result)
          finished(std::move(*result));
        else
          finished({active().modelVersion, detection::SettingsUpdate::Failure::Interrupted});
      });
  return std::nullopt;
}
