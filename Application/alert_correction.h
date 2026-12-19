#ifndef APPLICATION_ALERT_CORRECTION_H
#define APPLICATION_ALERT_CORRECTION_H

#include "../Detection/domain/training_state.h"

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
  detection::FeedbackFailure error;
  bool feedbackSaved = false;
  std::optional<detection::FlowModelReload> flowModel = std::nullopt;
  std::optional<int> withdrawnRuleId = std::nullopt;
};

#endif
