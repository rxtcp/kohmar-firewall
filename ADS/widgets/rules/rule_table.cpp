#include "rule_table.h"

#include <QCoreApplication>
#include <QHostAddress>
#include <QTableWidget>
#include <algorithm>

namespace rule_table {
namespace {
constexpr int statusColumn = 10;
} // namespace

Row project(const policy::ResolvedRule &rule) {
  return {rule.rule.id, {rule.rule.match, rule.sourceName, rule.destinationName}, std::nullopt};
}

Row project(const policy::InactiveDnsSelector &rule) {
  return {{0}, {rule.match, rule.selector.source.name, rule.selector.destination.name}, rule};
}

Row project(const policy::AppliedRule &rule) { return {rule.id, {rule.match, "-", "-"}, std::nullopt}; }

QString displayAddress(std::optional<std::uint32_t> address) {
  return address ? QHostAddress(*address).toString() : QStringLiteral("-");
}

int rowForId(const QTableWidget &table, int id) {
  for (int row = 0; row < table.rowCount(); ++row)
    if (table.item(row, 0)->data(Qt::UserRole).toInt() == id)
      return row;
  return -1;
}

void writeRow(QTableWidget *table, int row, const Row &rule) {
  const bool sorting = table->isSortingEnabled();
  table->setSortingEnabled(false);
  const QStringList protocols{"Any", "TCP", "UDP", "ICMP"};
  const auto port = [](std::optional<std::uint16_t> value) {
    return value ? QString::number(*value) : QStringLiteral("Any");
  };
  const auto address = [](std::optional<std::uint32_t> ip, const policy::DnsEndpoint *endpoint) {
    if (endpoint && endpoint->usesDns())
      return QObject::tr("Unresolved");
    return ip ? displayAddress(ip) : QStringLiteral("Any");
  };
  const auto &match = rule.criteria.match;
  const auto *selector = rule.inactive ? &rule.inactive->selector : nullptr;
  const QStringList columns{QString::number(qAbs(qint64(rule.id.value))),
                            match.direction == policy::Direction::Input ? "Input" : "Output",
                            address(match.source, selector ? &selector->source : nullptr),
                            port(match.sourcePort),
                            address(match.destination, selector ? &selector->destination : nullptr),
                            port(match.destinationPort),
                            protocols.value(static_cast<int>(match.protocol)),
                            match.verdict == policy::Verdict::Drop ? "Deny" : "Accept",
                            rule.criteria.sourceName,
                            rule.criteria.destinationName};
  for (int i = 0; i < columns.size(); ++i) {
    auto *item = new QTableWidgetItem(columns.at(i));
    item->setFlags(item->flags() & ~Qt::ItemIsEditable);
    if (i == 0) {
      item->setData(Qt::UserRole, rule.id.value);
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

QString status(const Row &rule, const policy::AppliedPolicy &kernelRules,
               const std::optional<policy::FilterState> &state) {
  if (rule.inactive)
    return QCoreApplication::translate("RulesForm", "Awaiting DNS addresses");
  if (!state)
    return QCoreApplication::translate("RulesForm", "Kernel status unavailable");
  const auto covers = [](const policy::RuleMatch &a, const policy::RuleMatch &b) {
    return a.direction == b.direction && (a.protocol == policy::Protocol::Any || a.protocol == b.protocol) &&
           (!a.source || a.source == b.source) && (!a.destination || a.destination == b.destination) &&
           (!a.sourcePort || a.sourcePort == b.sourcePort) &&
           (!a.destinationPort || a.destinationPort == b.destinationPort);
  };
  const auto current = std::find_if(kernelRules.cbegin(), kernelRules.cend(), [&](const auto &candidate) {
    return candidate.id.value == rule.id.value && candidate.match == rule.criteria.match;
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
  const auto previous = std::find_if(kernelRules.cbegin(), current, [&](const auto &earlier) {
    return covers(earlier.match, rule.criteria.match);
  });
  if (previous != current)
    return QCoreApplication::translate("RulesForm", "Covered by rule %1").arg(previous->id.value);
  return QCoreApplication::translate("RulesForm", "%1 packets matched").arg(current->packetsMatched);
}

void updateStatuses(QTableWidget &table, const policy::AppliedPolicy &kernelRules,
                    const std::optional<policy::FilterState> &state) {
  const bool sorted = table.isSortingEnabled();
  table.setSortingEnabled(false);
  for (int row = 0; row < table.rowCount(); ++row) {
    const auto rule = table.item(row, 0)->data(Qt::UserRole + 1).value<Row>();
    auto *cell = new QTableWidgetItem(status(rule, kernelRules, state));
    cell->setFlags(cell->flags() & ~Qt::ItemIsEditable);
    table.setItem(row, statusColumn, cell);
  }
  table.setSortingEnabled(sorted);
}
} // namespace rule_table
