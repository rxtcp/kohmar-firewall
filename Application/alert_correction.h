#ifndef APPLICATION_ALERT_CORRECTION_H
#define APPLICATION_ALERT_CORRECTION_H

#include <QString>

enum class AlertCorrectionStatus {
  Corrected,
  PreviousFlowModel,
  SaveFailed,
  RuleRemovalPending,
  Unavailable,
  Busy
};

struct AlertCorrectionResult {
  AlertCorrectionStatus status;
  QString error;
};

#endif
