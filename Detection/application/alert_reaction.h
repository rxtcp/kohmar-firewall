#ifndef ADS_ALERT_REACTION_H
#define ADS_ALERT_REACTION_H

#include "../domain/alert_history.h"
#include "../domain/reaction_target.h"

class AlertReaction {
public:
  virtual ~AlertReaction() = default;
  virtual void request(AlertId alert, const detection::ReactionTarget &target,
                       detection::ReactionSource source) = 0;
  virtual void forget(AlertId alert) = 0;
};

#endif
