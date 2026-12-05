#ifndef APPLICATION_ALERT_REACTIONS_H
#define APPLICATION_ALERT_REACTIONS_H

#include "alert_correction.h"
#include "../Policy/application/automatic_rules.h"
#include "../Detection/application/alert_reaction.h"
#include "../Detection/application/anomaly_processing.h"

#include <map>

class AlertReactions final : public AlertReaction {
public:
  explicit AlertReactions(AutomaticRules &automaticRules) : automaticRules(automaticRules) {}

  void request(AlertId alert, const detection::ReactionTarget &target,
               detection::ReactionSource source) override;
  void forget(AlertId alert) override;
  void withdraw(AlertId alert, std::function<void(bool)> finished);
  void correct(AnomalyProcessing &processing, AlertId alert,
               std::function<void(const AlertCorrectionResult &)> finished,
               const std::function<void()> &flowModelReloaded = {});

private:
  AutomaticRules &automaticRules;
  std::map<AlertId, policy::AutomaticRule> byAlert;
};

#endif
