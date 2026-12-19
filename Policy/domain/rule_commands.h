#ifndef POLICY_RULE_COMMANDS_H
#define POLICY_RULE_COMMANDS_H

#include "dns_selector.h"

#include <variant>

namespace policy {

inline QString addressWithPrefix(QString address, unsigned prefix) {
  return prefix == 32 ? address : address + '/' + QString::number(prefix);
}

// The network address must be canonical. RuleMatch::valid checks the host bits.
inline unsigned extractPrefix(QString &address) {
  const auto slash = address.indexOf('/');
  if (slash < 0)
    return 32;
  const auto suffix = address.mid(slash + 1);
  address.truncate(slash);
  const unsigned prefix = suffix.toUInt();
  return prefix <= 32 && QString::number(prefix) == suffix ? prefix : 33;
}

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
  auto criteria = a.match;
  criteria.enabled = b.match.enabled;
  return criteria == b.match && name(a.sourceName) == name(b.sourceName) &&
         name(a.destinationName) == name(b.destinationName);
}

using RemoveRule = std::variant<RuleId, InactiveDnsSelector>;
struct ReorderRules {
  QList<RuleId> order;
};
using PolicyChange = std::variant<QList<CreateRule>, EditRule, RemoveRule, ReorderRules>;

} // namespace policy

#endif
