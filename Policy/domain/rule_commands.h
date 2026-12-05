#ifndef POLICY_RULE_COMMANDS_H
#define POLICY_RULE_COMMANDS_H

#include "dns_selector.h"

#include <variant>

namespace policy {

struct CreateRule {
  RuleMatch match;
  QString sourceName;
  QString destinationName;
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

using RemoveRule = std::variant<RuleId, InactiveDnsSelector>;
using PolicyChange = std::variant<QList<CreateRule>, EditRule, RemoveRule>;

} // namespace policy

#endif
