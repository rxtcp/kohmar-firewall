#include "saved_policy.h"

#include <algorithm>
#include <tuple>
#include <utility>

namespace policy {

RulePriority RulePriority::effective(RulePriority priority, RuleId id) {
  return priority.value > 0 ? priority : RulePriority{id.value};
}

bool RuleMatch::valid() const {
  return (direction == Direction::Input || direction == Direction::Output) && protocol <= Protocol::Icmp &&
         verdict <= Verdict::Accept && (protocol != Protocol::Icmp || (!sourcePort && !destinationPort));
}

bool RuleMatch::covers(const RuleMatch &other) const {
  return direction == other.direction && (protocol == Protocol::Any || protocol == other.protocol) &&
         (!source || source == other.source) && (!destination || destination == other.destination) &&
         (!sourcePort || sourcePort == other.sourcePort) &&
         (!destinationPort || destinationPort == other.destinationPort);
}

bool RuleMatch::operator==(const RuleMatch &other) const {
  return std::tie(direction, source, destination, sourcePort, destinationPort, protocol, verdict) ==
         std::tie(other.direction, other.source, other.destination, other.sourcePort, other.destinationPort,
                  other.protocol, other.verdict);
}

SavedPolicy::SavedPolicy(std::vector<SavedRule> rules) : orderedRules(std::move(rules)) {}

std::optional<SavedPolicy> SavedPolicy::order(std::vector<SavedRule> rules) {
  for (auto &rule : rules) {
    if (rule.id.value <= 0 || !rule.match.valid())
      return std::nullopt;
    rule.priority = RulePriority::effective(rule.priority, rule.id);
  }
  std::sort(rules.begin(), rules.end(), [](const SavedRule &a, const SavedRule &b) {
    return std::pair{a.priority.value, a.id.value} < std::pair{b.priority.value, b.id.value};
  });
  return SavedPolicy(std::move(rules));
}

} // namespace policy
