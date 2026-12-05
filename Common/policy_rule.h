#ifndef COMMON_POLICY_RULE_H
#define COMMON_POLICY_RULE_H

#include "../Policy/domain/rule_commands.h"

#include <QList>
#include <QMetaType>
#include <QString>

struct Rule {
  int id_rule;
  unsigned int in_out;
  QString ip_src;
  QString ip_dest;
  int port_src;
  int port_dest;
  unsigned int proto;
  unsigned int action;
  QString host_name_dest;
  QString host_name_src;
  int priority = 0;
  quint64 packetsMatched = 0;
};
Q_DECLARE_METATYPE(Rule)

std::optional<policy::RuleMatch> parseRuleMatch(const Rule &rule);
std::optional<policy::SavedPolicy> makeSavedPolicy(const QList<Rule> &rows);
Rule presentAppliedRule(const policy::AppliedRule &rule);
std::optional<policy::CreateRule> ruleCriteria(const Rule &rule);
std::optional<policy::InactiveDnsSelector> inactiveSelector(const Rule &rule);
Rule presentRule(const policy::CreateRule &rule);
Rule presentRule(const policy::ResolvedRule &rule);
Rule presentRule(const policy::InactiveDnsSelector &rule);

#endif
