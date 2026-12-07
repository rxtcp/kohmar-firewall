#ifndef ADS_WIDGET_FIXTURE_H
#define ADS_WIDGET_FIXTURE_H

#include "ADS/widgets/rules/addruleform.h"
#include "Policy/adapters/sqlite/sqlite_rule_row.h"
#include "policy_fixture.h"

#include <QApplication>
#include <QHostAddress>
#include <QMessageBox>
#include <QTimer>
#include <functional>

class MainWindow;
class AdsApplication;
class QTableWidget;

namespace ads_test {
void answerMessageBox(int response = QMessageBox::Ok, QString *text = nullptr);
void setRuleEditor(AddRuleForm &editor, const SqliteRuleRow &rule);
bool refreshAndWait(AdsApplication &application);
bool applySettingsAndWait(MainWindow &window);
QStringList rowText(const QTableWidget &table, int row);

template <typename Action> void answerRuleEditor(Action action) {
    QTimer::singleShot(0, [action] {
        if (auto *editor = qobject_cast<AddRuleForm *>(QApplication::activeModalWidget()))
            action(*editor);
    });
}
} // namespace ads_test

#endif
