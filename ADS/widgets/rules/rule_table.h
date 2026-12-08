#ifndef ADS_RULE_TABLE_H
#define ADS_RULE_TABLE_H

#include "../../../Policy/domain/rule_commands.h"

#include <QMetaType>

class QTableWidget;

namespace rule_table {
struct Row {
  policy::RuleId id;
  policy::CreateRule criteria;
  std::optional<policy::InactiveDnsSelector> inactive;
};

Row project(const policy::ResolvedRule &rule);
Row project(const policy::InactiveDnsSelector &selector);
Row project(const policy::AppliedRule &rule);
QString displayAddress(std::optional<std::uint32_t> address);
void configureStatus(QTableWidget &table);
Row readRow(const QTableWidget &table, int row);
int rowForId(const QTableWidget &table, policy::RuleId id);
void writeRow(QTableWidget *table, int row, const Row &rule);
QString status(const Row &rule, const policy::AppliedPolicy &kernelRules,
               const std::optional<policy::FilterState> &state);
void updateStatuses(QTableWidget &table, const policy::AppliedPolicy &kernelRules,
                    const std::optional<policy::FilterState> &state);
} // namespace rule_table

Q_DECLARE_METATYPE(rule_table::Row)

#endif
