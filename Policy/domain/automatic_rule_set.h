#ifndef POLICY_AUTOMATIC_RULE_SET_H
#define POLICY_AUTOMATIC_RULE_SET_H

#include "saved_policy.h"

#include <deque>

namespace policy {

struct AutomaticRule {
  RuleId id;
  RuleMatch match;
};

class AutomaticRuleSet {
public:
  struct Request {
    AutomaticRule rule;
    bool queued;
  };
  struct Reconciliation {
    std::vector<RuleId> expired;
    std::vector<AutomaticRule> resolved;
  };

  std::optional<Request> request(const RuleMatch &match);
  std::optional<AutomaticRule> beginNext();
  std::optional<AutomaticRule> complete(PublicationResult result);
  const std::optional<AutomaticRule> &active() const { return inFlight; }
  bool cancel(RuleId id);
  bool withdrawn(const AutomaticRule &rule);
  Reconciliation reconcile(AppliedPolicy observed);
  const AppliedPolicy &confirmed() const { return installed; }
  void discardPending() { pending.clear(); }

private:
  int nextId = -1;
  std::deque<AutomaticRule> pending;
  std::vector<AutomaticRule> unconfirmed;
  std::optional<AutomaticRule> inFlight;
  AppliedPolicy installed;
};

} // namespace policy

#endif
