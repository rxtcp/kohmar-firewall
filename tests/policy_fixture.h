#ifndef ADS_POLICY_FIXTURE_H
#define ADS_POLICY_FIXTURE_H

#include "Policy/adapters/sqlite/sqlite_rule_row.h"

#include <QHostAddress>
#include <functional>

namespace ads_test {

extern QList<QHostAddress> rotatingAddresses;
extern QList<QHostAddress> secondHostAddresses;
extern bool temporaryDnsFailure;
extern std::function<void()> observeRotatingLookup;

SqliteRuleRow exampleRule();
bool copyDatabaseFixture();
bool executeSql(const QString &path, const QStringList &statements);

bool insertRule(SqliteRuleRow &row);
bool insertRules(std::initializer_list<std::reference_wrapper<SqliteRuleRow>> rows);
bool modifyRule(SqliteRuleRow &row);
bool eraseRule(int id);
QList<SqliteRuleRow> readPolicyRows(bool *success = nullptr, bool resolveNames = true,
                                    bool includeInactive = false);
bool readBootRows(const QString &path, QList<SqliteRuleRow> &rows, bool resolveNames = false);
} // namespace ads_test

#endif
