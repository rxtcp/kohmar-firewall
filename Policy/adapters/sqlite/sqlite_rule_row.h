#ifndef COMMON_SQLITE_RULE_ROW_H
#define COMMON_SQLITE_RULE_ROW_H

#include "../../domain/rule_commands.h"

#include <QList>
#include <QString>

struct SqliteRuleRow {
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
  bool enabled = true;
};

std::optional<policy::RuleMatch> parseRuleMatch(const SqliteRuleRow &rule);
std::optional<policy::SavedPolicy> makeSavedPolicy(const QList<SqliteRuleRow> &rows);
std::optional<policy::CreateRule> ruleCriteria(const SqliteRuleRow &rule);
std::optional<policy::InactiveDnsSelector> inactiveSelector(const SqliteRuleRow &rule);
SqliteRuleRow toSqliteRow(const policy::CreateRule &rule);
SqliteRuleRow toSqliteRow(const policy::ResolvedRule &rule);
SqliteRuleRow toSqliteRow(const policy::InactiveDnsSelector &rule);

#endif
