#ifndef POLICY_RULE_COMMANDS_H
#define POLICY_RULE_COMMANDS_H

#include "dns_selector.h"

#include <variant>

namespace policy {

struct CreateRule {
  RuleMatch match;
  // A named endpoint without an address is resolved when creating the rule.
  // An endpoint with both fields identifies a selected pair in the selector.
  QString sourceName;
  QString destinationName;
  RulePriority priority{};
};

struct EditRule {
  RuleId id;
  CreateRule criteria;
};

struct ResolvedRule {
  SavedRule rule;
  QString sourceName;
  QString destinationName;
};

struct InactiveDnsSelector {
  DnsSelector selector;
  RuleMatch match;
};

enum class RuleChangeError {
  InvalidRule,
  SourceLookupFailed,
  SourceHasNoAddress,
  DestinationLookupFailed,
  DestinationHasNoAddress,
  DnsBudgetExceeded,
  DnsBusy,
  RuleLimit,
  Duplicate,
  Busy,
  StorageBusy,
  Storage
};

inline bool sameRuleCriteria(const CreateRule &a, const CreateRule &b) {
  const auto name = [](const QString &value) {
    return DnsEndpoint::isName(value) ? DnsEndpoint::canonicalName(value) : QString{};
  };
  return a.match == b.match && name(a.sourceName) == name(b.sourceName) &&
         name(a.destinationName) == name(b.destinationName);
}

using RemoveRule = std::variant<RuleId, InactiveDnsSelector>;
using PolicyChange = std::variant<QList<CreateRule>, EditRule, RemoveRule>;

} // namespace policy

#endif
