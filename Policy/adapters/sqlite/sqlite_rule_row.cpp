#include "sqlite_rule_row.h"

#include <QHostAddress>
#include <utility>

std::optional<policy::RuleMatch> parseRuleMatch(const SqliteRuleRow &rule) {
  constexpr auto maxPort = 65535;
  if (rule.port_src < -1 || rule.port_src > maxPort || rule.port_dest < -1 || rule.port_dest > maxPort)
    return std::nullopt;

  bool sourceValid = false, destinationValid = false;
  auto src = rule.ip_src, dst = rule.ip_dest;
  const auto sourcePrefix = policy::extractPrefix(src), destinationPrefix = policy::extractPrefix(dst);
  const auto source = QHostAddress(src).toIPv4Address(&sourceValid);
  const auto destination = QHostAddress(dst).toIPv4Address(&destinationValid);
  if ((!sourceValid && rule.ip_src != "-") || (!destinationValid && rule.ip_dest != "-"))
    return std::nullopt;

  policy::RuleMatch result{static_cast<policy::Direction>(rule.in_out),
                           sourceValid ? std::optional{source} : std::nullopt,
                           destinationValid ? std::optional{destination} : std::nullopt,
                           rule.port_src == -1 ? std::nullopt : std::optional<std::uint16_t>(rule.port_src),
                           rule.port_dest == -1 ? std::nullopt : std::optional<std::uint16_t>(rule.port_dest),
                           static_cast<policy::Protocol>(rule.proto),
                           static_cast<policy::Verdict>(rule.action),
                           sourcePrefix,
                           destinationPrefix,
                           rule.enabled};
  if (!result.valid())
    return std::nullopt;
  return result;
}

std::optional<policy::SavedPolicy> makeSavedPolicy(const QList<SqliteRuleRow> &rows) {
  std::vector<policy::SavedRule> rules;
  rules.reserve(static_cast<std::size_t>(rows.size()));
  for (const auto &row : rows) {
    const auto match = parseRuleMatch(row);
    if (!match)
      return std::nullopt;
    rules.push_back({{row.id_rule}, {row.priority}, *match});
  }
  return policy::SavedPolicy::order(std::move(rules));
}

std::optional<policy::CreateRule> ruleCriteria(const SqliteRuleRow &rule) {
  const auto match = parseRuleMatch(rule);
  if (!match)
    return std::nullopt;
  return policy::CreateRule{*match, rule.host_name_src, rule.host_name_dest};
}

std::optional<policy::InactiveDnsSelector> inactiveSelector(const SqliteRuleRow &rule) {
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

SqliteRuleRow toSqliteRow(const policy::CreateRule &rule) {
  const auto address = [](std::optional<std::uint32_t> value, unsigned prefix) {
    return value ? policy::addressWithPrefix(QHostAddress(*value).toString(), prefix) : QStringLiteral("-");
  };
  const auto &match = rule.match;
  return {0,
          static_cast<unsigned>(match.direction),
          address(match.source, match.sourcePrefix),
          address(match.destination, match.destinationPrefix),
          match.sourcePort ? *match.sourcePort : -1,
          match.destinationPort ? *match.destinationPort : -1,
          static_cast<unsigned>(match.protocol),
          static_cast<unsigned>(match.verdict),
          rule.destinationName,
          rule.sourceName,
          rule.priority.value,
          match.enabled};
}

SqliteRuleRow toSqliteRow(const policy::ResolvedRule &rule) {
  auto result = toSqliteRow(policy::CreateRule{rule.rule.match, rule.sourceName, rule.destinationName});
  result.id_rule = rule.rule.id.value;
  result.priority = rule.rule.priority.value;
  return result;
}

SqliteRuleRow toSqliteRow(const policy::InactiveDnsSelector &rule) {
  const auto &selector = rule.selector;
  auto result = toSqliteRow(policy::CreateRule{rule.match, selector.source.name, selector.destination.name});
  result.ip_src = selector.source.literal;
  result.ip_dest = selector.destination.literal;
  result.priority = selector.priority.value;
  return result;
}
