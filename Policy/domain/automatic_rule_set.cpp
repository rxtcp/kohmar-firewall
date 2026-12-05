#include "automatic_rule_set.h"

#include <algorithm>
#include <limits>
#include <utility>

namespace policy {
namespace {
constexpr std::size_t pendingLimit = 128;

bool sameRule(const AppliedRule &installed, const AutomaticRule &request) {
  return installed.id.value == request.id.value && installed.match == request.match;
}
} // namespace

std::optional<AutomaticRuleSet::Request> AutomaticRuleSet::request(const RuleMatch &match) {
  if (!match.valid())
    return std::nullopt;
  if (inFlight && inFlight->match == match)
    return Request{*inFlight, false};
  const auto matches = [&](const auto &rule) { return rule.match == match; };
  const auto waiting = std::find_if(unconfirmed.cbegin(), unconfirmed.cend(), matches);
  if (waiting != unconfirmed.cend())
    return Request{*waiting, false};
  const auto queued = std::find_if(pending.cbegin(), pending.cend(), matches);
  if (queued != pending.cend())
    return Request{*queued, false};
  const auto current = std::find_if(installed.cbegin(), installed.cend(), matches);
  if (current != installed.cend())
    return Request{{current->id, current->match}, false};
  if (pending.size() + unconfirmed.size() >= pendingLimit || nextId == std::numeric_limits<int>::min())
    return std::nullopt;

  pending.push_back({{nextId--}, match});
  return Request{pending.back(), true};
}

std::optional<AutomaticRule> AutomaticRuleSet::beginNext() {
  if (inFlight || pending.empty())
    return std::nullopt;
  inFlight = pending.front();
  pending.pop_front();
  return inFlight;
}

std::optional<AutomaticRule> AutomaticRuleSet::complete(PublicationResult result) {
  if (!inFlight)
    return std::nullopt;
  if (result == PublicationResult::Applied)
    installed.push_back({inFlight->id, inFlight->match, 0});
  if (result == PublicationResult::Pending)
    unconfirmed.push_back(*inFlight);
  return std::exchange(inFlight, std::nullopt);
}

bool AutomaticRuleSet::cancel(RuleId id) {
  const auto it = std::find_if(pending.begin(), pending.end(),
                               [&](const auto &rule) { return rule.id.value == id.value; });
  if (it == pending.end())
    return false;
  pending.erase(it);
  return true;
}

bool AutomaticRuleSet::withdrawn(const AutomaticRule &rule) {
  const auto size = installed.size();
  const auto old = std::find_if(installed.begin(), installed.end(),
                                [&](const auto &entry) { return sameRule(entry, rule); });
  if (old != installed.end())
    installed.erase(old);
  const auto firstWithdrawn = std::remove_if(unconfirmed.begin(), unconfirmed.end(), [&](const auto &entry) {
    return entry.id.value == rule.id.value;
  });
  unconfirmed.erase(firstWithdrawn, unconfirmed.end());
  return installed.size() != size;
}

AutomaticRuleSet::Reconciliation AutomaticRuleSet::reconcile(AppliedPolicy observed) {
  const auto isPresent = [&](const AutomaticRule &rule) {
    return std::any_of(observed.cbegin(), observed.cend(),
                       [&](const auto &entry) { return sameRule(entry, rule); });
  };
  Reconciliation result;
  for (const auto &rule : installed)
    if (!isPresent({rule.id, rule.match}))
      result.expired.push_back(rule.id);
  for (const auto &rule : unconfirmed) {
    if (isPresent(rule))
      result.resolved.push_back(rule);
    else
      result.expired.push_back(rule.id);
  }
  unconfirmed.clear();
  for (const auto &rule : observed)
    if (rule.id.value > std::numeric_limits<int>::min())
      nextId = std::min(nextId, rule.id.value - 1);
  installed = std::move(observed);
  return result;
}

} // namespace policy
