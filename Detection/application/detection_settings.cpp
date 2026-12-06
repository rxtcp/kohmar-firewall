#include "detection_settings.h"

#include <utility>

DetectionSettings::DetectionSettings(DetectionSettingsPort &detectors) : detectors(detectors) {}

std::optional<QString> DetectionSettings::apply(const Values &requested,
                                                std::function<void(detection::SettingsUpdate)> finished) {
  if (!accepting)
    return QObject::tr("The application is stopping.");
  if (applying())
    return QObject::tr("Settings are already being applied.");
  if (!requested.valid(detection::minimumTcpThreshold, detection::minimumFlowWindow, maximumFlowWindow()))
    return QObject::tr("The requested settings are out of range.");

  applyingTask.start(
      this, [detectors = &detectors, requested] { return detectors->applySettings(requested); },
      [this, finished = std::move(finished)](std::optional<detection::SettingsUpdate> result) {
        if (result)
          finished(std::move(*result));
        else
          finished({active().modelVersion, QObject::tr("The operation ended before applying the settings.")});
      });
  return std::nullopt;
}
