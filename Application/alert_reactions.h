#ifndef APPLICATION_ALERT_REACTIONS_H
#define APPLICATION_ALERT_REACTIONS_H

#include "alert_correction.h"
#include "../Policy/application/automatic_rules.h"
#include "../Detection/application/alert_reaction.h"
#include "../Detection/application/anomaly_processing.h"

#include <map>

class AlertReactions final : public AlertReaction {
public:
  using RuleLinked = std::function<void(AlertId, policy::RuleId)>;
  explicit AlertReactions(AutomaticRules &automaticRules, RuleLinked linked = {})
      : automaticRules(automaticRules), linked(std::move(linked)) {}

  void setEnabled(bool value) { enabled = value; }
  void request(AlertId alert, const detection::ReactionTarget &target,
               detection::ReactionSource source) override;
  void forget(AlertId alert) override;
  void withdraw(AlertId alert, std::function<void(bool)> finished);
  void correct(AnomalyProcessing &processing, AlertId alert,
               std::function<void(const AlertCorrectionResult &)> finished,
               const std::function<void()> &flowModelReloaded = {});

private:
  AutomaticRules &automaticRules;
  RuleLinked linked;
  bool enabled = true;
  std::map<AlertId, policy::AutomaticRule> byAlert;
};

#endif
