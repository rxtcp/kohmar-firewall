#include "rule_table.h"

#include <QCoreApplication>
#include <QTableWidget>
#include <algorithm>

namespace rule_table {
namespace {
constexpr int statusColumn = 10;
} // namespace

int rowForId(const QTableWidget &table, int id) {
  for (int row = 0; row < table.rowCount(); ++row)
    if (table.item(row, 0)->data(Qt::UserRole).toInt() == id)
      return row;
  return -1;
}

void writeRow(QTableWidget *table, int row, const Rule &rule) {
  const bool sorting = table->isSortingEnabled();
  table->setSortingEnabled(false);
  const QStringList protocols{"Any", "TCP", "UDP", "ICMP"};
  const auto port = [](int p) { return p == -1 ? QStringLiteral("Any") : QString::number(p); };
  const auto address = [](const QString &ip) {
    return ip == "-" ? QStringLiteral("Any") : ip.isEmpty() ? QObject::tr("Unresolved") : ip;
  };
  const QStringList columns{QString::number(qAbs(qint64(rule.id_rule))),
                            rule.in_out == 1 ? "Input" : "Output",
                            address(rule.ip_src),
                            port(rule.port_src),
                            address(rule.ip_dest),
                            port(rule.port_dest),
                            protocols.value(rule.proto),
                            rule.action == unsigned(policy::Verdict::Drop) ? "Deny" : "Accept",
                            rule.host_name_src,
                            rule.host_name_dest};
  for (int i = 0; i < columns.size(); ++i) {
    auto *item = new QTableWidgetItem(columns.at(i));
    item->setFlags(item->flags() & ~Qt::ItemIsEditable);
    if (i == 0) {
      item->setData(Qt::UserRole, rule.id_rule);
      item->setData(Qt::UserRole + 1, QVariant::fromValue(rule));
    }
    table->setItem(row, i, item);
  }
  table->setSortingEnabled(sorting);
}

void configureStatus(QTableWidget &table) {
  table.setColumnCount(statusColumn + 1);
  table.setHorizontalHeaderItem(statusColumn,
                                new QTableWidgetItem(QCoreApplication::translate("RulesForm", "Status")));
  table.setColumnWidth(statusColumn, 160);
}

QString status(const Rule &rule, const QList<Rule> &kernelRules,
               const std::optional<policy::FilterState> &state) {
  if (!rule.id_rule)
    return QCoreApplication::translate("RulesForm", "Awaiting DNS addresses");
  if (!state)
    return QCoreApplication::translate("RulesForm", "Kernel status unavailable");
  const auto covers = [](const Rule &a, const Rule &b) {
    return a.in_out == b.in_out && (a.proto == 0 || a.proto == b.proto) &&
           (a.ip_src == "-" || a.ip_src == b.ip_src) && (a.ip_dest == "-" || a.ip_dest == b.ip_dest) &&
           (a.port_src == -1 || a.port_src == b.port_src) &&
           (a.port_dest == -1 || a.port_dest == b.port_dest);
  };
  const auto current = std::find_if(kernelRules.cbegin(), kernelRules.cend(), [&](const Rule &candidate) {
    return candidate.id_rule == rule.id_rule && candidate.action == rule.action && covers(candidate, rule) &&
           covers(rule, candidate);
  });
  if (current == kernelRules.cend())
    return QCoreApplication::translate("RulesForm", "Awaiting kernel synchronization");
  if (!state->configured)
    return QCoreApplication::translate("RulesForm", "Filtering disabled");
  if (!state->hooksActive)
    return QCoreApplication::translate("RulesForm", "Firewall hooks inactive");
  if (!state->enabled)
    return QCoreApplication::translate("RulesForm", "Filtering paused");
  if (!state->policyReady)
    return QCoreApplication::translate("RulesForm", "Waiting for saved policy");
  const auto previous =
      std::find_if(kernelRules.cbegin(), current, [&](const Rule &earlier) { return covers(earlier, rule); });
  if (previous != current)
    return QCoreApplication::translate("RulesForm", "Covered by rule %1").arg(previous->id_rule);
  return QCoreApplication::translate("RulesForm", "%1 packets matched").arg(current->packetsMatched);
}

void updateStatuses(QTableWidget &table, const QList<Rule> &kernelRules,
                    const std::optional<policy::FilterState> &state) {
  const bool sorted = table.isSortingEnabled();
  table.setSortingEnabled(false);
  for (int row = 0; row < table.rowCount(); ++row) {
    const auto rule = table.item(row, 0)->data(Qt::UserRole + 1).value<Rule>();
    auto *cell = new QTableWidgetItem(status(rule, kernelRules, state));
    cell->setFlags(cell->flags() & ~Qt::ItemIsEditable);
    table.setItem(row, statusColumn, cell);
  }
  table.setSortingEnabled(sorted);
}
} // namespace rule_table
