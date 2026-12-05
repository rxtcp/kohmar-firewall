#include "policy_rule.h"

#include <QHostAddress>
#include <utility>

std::optional<policy::RuleMatch> parseRuleMatch(const Rule &rule) {
  constexpr auto maxPort = 65535;
  if (rule.port_src < -1 || rule.port_src > maxPort || rule.port_dest < -1 || rule.port_dest > maxPort)
    return std::nullopt;

  bool sourceValid = false, destinationValid = false;
  const auto source = QHostAddress(rule.ip_src).toIPv4Address(&sourceValid);
  const auto destination = QHostAddress(rule.ip_dest).toIPv4Address(&destinationValid);
  if ((!sourceValid && rule.ip_src != "-") || (!destinationValid && rule.ip_dest != "-"))
    return std::nullopt;

  policy::RuleMatch result{static_cast<policy::Direction>(rule.in_out),
                           sourceValid ? std::optional{source} : std::nullopt,
                           destinationValid ? std::optional{destination} : std::nullopt,
                           rule.port_src == -1 ? std::nullopt : std::optional<std::uint16_t>(rule.port_src),
                           rule.port_dest == -1 ? std::nullopt : std::optional<std::uint16_t>(rule.port_dest),
                           static_cast<policy::Protocol>(rule.proto),
                           static_cast<policy::Verdict>(rule.action)};
  if (!result.valid())
    return std::nullopt;
  return result;
}

std::optional<policy::SavedPolicy> makeSavedPolicy(const QList<Rule> &rows) {
  std::vector<policy::SavedRule> rules;
  rules.reserve(rows.size());
  for (const auto &row : rows) {
    const auto match = parseRuleMatch(row);
    if (!match)
      return std::nullopt;
    rules.push_back({{row.id_rule}, {row.priority}, *match});
  }
  return policy::SavedPolicy::order(std::move(rules));
}

Rule presentAppliedRule(const policy::AppliedRule &rule) {
  const auto &match = rule.match;
  const auto address = [](std::optional<std::uint32_t> value) {
    return value ? QHostAddress(*value).toString() : QStringLiteral("-");
  };
  return Rule{rule.id.value,
              static_cast<unsigned>(match.direction),
              address(match.source),
              address(match.destination),
              match.sourcePort ? *match.sourcePort : -1,
              match.destinationPort ? *match.destinationPort : -1,
              static_cast<unsigned>(match.protocol),
              static_cast<unsigned>(match.verdict),
              "-",
              "-",
              0,
              rule.packetsMatched};
}

std::optional<policy::CreateRule> ruleCriteria(const Rule &rule) {
  const auto match = parseRuleMatch(rule);
  if (!match)
    return std::nullopt;
  return policy::CreateRule{*match, rule.host_name_src, rule.host_name_dest};
}

std::optional<policy::InactiveDnsSelector> inactiveSelector(const Rule &rule) {
  policy::DnsSelector selector{
      {rule.host_name_src, rule.ip_src}, {rule.host_name_dest, rule.ip_dest}, {rule.priority}};
  if (!selector.usesDns())
    return std::nullopt;
  auto criteria = rule;
  if (selector.source.usesDns())
    criteria.ip_src = "-";
  if (selector.destination.usesDns())
    criteria.ip_dest = "-";
  const auto match = parseRuleMatch(criteria);
  if (!match)
    return std::nullopt;
  return policy::InactiveDnsSelector{std::move(selector), *match};
}

Rule presentRule(const policy::CreateRule &rule) {
  auto result = presentAppliedRule({{0}, rule.match, 0});
  result.host_name_src = rule.sourceName;
  result.host_name_dest = rule.destinationName;
  return result;
}

Rule presentRule(const policy::ResolvedRule &rule) {
  auto result = presentRule(policy::CreateRule{rule.rule.match, rule.sourceName, rule.destinationName});
  result.id_rule = rule.rule.id.value;
  result.priority = rule.rule.priority.value;
  return result;
}

Rule presentRule(const policy::InactiveDnsSelector &rule) {
  const auto &selector = rule.selector;
  auto result = presentRule(policy::CreateRule{rule.match, selector.source.name, selector.destination.name});
  result.ip_src = selector.source.literal;
  result.ip_dest = selector.destination.literal;
  result.priority = selector.priority.value;
  return result;
}
