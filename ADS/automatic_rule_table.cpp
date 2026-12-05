#include "automatic_rule_table.h"

#include "../Common/policy_rule.h"
#include <QTableWidget>
#include <QTime>

void bindAutomaticRuleTable(AutomaticRules &rules, QTableWidget &table, AutomaticRules::Origin origin) {
  QObject::connect(&rules, &AutomaticRules::ruleStatusChanged, &table,
                   [&table, origin](const policy::AutomaticRule &installed, AutomaticRules::Origin source,
                                    bool pending) {
                     if (source != origin)
                       return;
                     const auto rule = presentAppliedRule({installed.id, installed.match, 0});
                     const auto port = [](int value) {
                       return value == -1 ? QStringLiteral("Any") : QString::number(value);
                     };
                     const QStringList values{QString::number(-qint64(rule.id_rule)),
                                              QTime::currentTime().toString("hh:mm:ss"),
                                              rule.ip_src,
                                              port(rule.port_src),
                                              rule.ip_dest,
                                              port(rule.port_dest)};
                     const int row = table.rowCount();
                     table.insertRow(row);
                     for (int column = 0; column < values.size(); ++column) {
                       auto *item = new QTableWidgetItem(values.at(column));
                       item->setFlags(item->flags() & ~Qt::ItemIsEditable);
                       if (pending)
                         item->setToolTip(QObject::tr("Waiting for confirmation from the kernel"));
                       if (column == 0)
                         item->setData(Qt::UserRole, rule.id_rule);
                       table.setItem(row, column, item);
                     }
                   });
  QObject::connect(&rules, &AutomaticRules::ruleStatusCleared, &table, [&table](int id) {
    for (int row = 0; row < table.rowCount(); ++row) {
      if (table.item(row, 0)->data(Qt::UserRole).toInt() == id) {
        table.removeRow(row);
        return;
      }
    }
  });
}
