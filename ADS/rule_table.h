#ifndef ADS_RULE_TABLE_H
#define ADS_RULE_TABLE_H

#include "../Common/policy_rule.h"

class QTableWidget;

namespace rule_table {
void configureStatus(QTableWidget &table);
int rowForId(const QTableWidget &table, int id);
void writeRow(QTableWidget *table, int row, const Rule &rule);
QString status(const Rule &rule, const QList<Rule> &kernelRules,
               const std::optional<policy::FilterState> &state);
void updateStatuses(QTableWidget &table, const QList<Rule> &kernelRules,
                    const std::optional<policy::FilterState> &state);
} // namespace rule_table

#endif
