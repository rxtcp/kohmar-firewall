#include "automatic_rule_table.h"

#include "rule_table.h"
#include <QTableWidget>
#include <QTime>

void bindAutomaticRuleTable(AutomaticPolicy &rules, QTableWidget &table, AutomaticPolicy::Origin origin) {
  QObject::connect(
      &rules, &AutomaticPolicy::ruleStatusChanged, &table,
      [&table, origin](const policy::AutomaticRule &installed, AutomaticPolicy::Origin source, bool pending) {
        if (source != origin)
          return;
        const auto &match = installed.match;
        const auto port = [](std::optional<std::uint16_t> value) {
          return value ? QString::number(*value) : QStringLiteral("Any");
        };
        const QStringList values{
            QString::number(-qint64(installed.id.value)),  QTime::currentTime().toString("hh:mm:ss"),
            rule_table::displayAddress(match.source),      port(match.sourcePort),
            rule_table::displayAddress(match.destination), port(match.destinationPort)};
        const int row = table.rowCount();
        table.insertRow(row);
        for (int column = 0; column < values.size(); ++column) {
          auto *item = new QTableWidgetItem(values.at(column));
          item->setFlags(item->flags() & ~Qt::ItemIsEditable);
          if (pending)
            item->setToolTip(QObject::tr("Waiting for confirmation from the kernel"));
          if (column == 0)
            item->setData(Qt::UserRole, QVariant::fromValue(installed.id));
          table.setItem(row, column, item);
        }
      });
  QObject::connect(&rules, &AutomaticPolicy::ruleStatusCleared, &table, [&table](policy::RuleId id) {
    for (int row = 0; row < table.rowCount(); ++row) {
      if (table.item(row, 0)->data(Qt::UserRole).value<policy::RuleId>() == id) {
        table.removeRow(row);
        return;
      }
    }
  });
}
