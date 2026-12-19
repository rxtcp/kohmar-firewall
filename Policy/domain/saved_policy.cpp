#include "saved_policy.h"

#include <algorithm>

#include <utility>

namespace policy {

RulePriority RulePriority::effective(RulePriority priority, RuleId id) {
  return priority.value > 0 ? priority : RulePriority{id.value};
}

namespace {
bool networkValid(std::optional<std::uint32_t> address, unsigned prefix) {
  return prefix == 32 || (prefix && prefix < 32 && address && (*address << prefix) == 0);
}
bool networkContains(std::optional<std::uint32_t> base, unsigned prefix, std::optional<std::uint32_t> address,
                     unsigned otherPrefix) {
  return !base || (address && prefix && prefix <= 32 && prefix <= otherPrefix &&
                   ((*base ^ *address) >> (32 - prefix)) == 0);
}
} // namespace

bool RuleMatch::valid() const {
  return networkValid(source, sourcePrefix) && networkValid(destination, destinationPrefix) &&
         (direction == Direction::Input || direction == Direction::Output) && protocol <= Protocol::Icmp &&
         verdict <= Verdict::Accept && (protocol != Protocol::Icmp || (!sourcePort && !destinationPort));
}

bool RuleMatch::covers(const RuleMatch &other) const {
  return enabled && other.enabled && direction == other.direction &&
         (protocol == Protocol::Any || protocol == other.protocol) &&
         networkContains(source, sourcePrefix, other.source, other.sourcePrefix) &&
         networkContains(destination, destinationPrefix, other.destination, other.destinationPrefix) &&
         (!sourcePort || sourcePort == other.sourcePort) &&
         (!destinationPort || destinationPort == other.destinationPort);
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
