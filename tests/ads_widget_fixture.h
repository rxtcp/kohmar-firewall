#ifndef ADS_WIDGET_FIXTURE_H
#define ADS_WIDGET_FIXTURE_H

#include "ADS/addruleform.h"

#include <QApplication>
#include <QHostAddress>
#include <QMessageBox>
#include <QTimer>
#include <functional>

class MainWindow;
class AdsApplication;
class QTableWidget;

namespace ads_test {
extern QList<QHostAddress> rotatingAddresses;
extern QList<QHostAddress> secondHostAddresses;
extern bool temporaryDnsFailure;
extern std::function<void()> observeRotatingLookup;

Rule exampleRule();
bool copyDatabaseFixture();
bool executeSql(const QString &path, const QStringList &statements);
void answerMessageBox(int response = QMessageBox::Ok, QString *text = nullptr);
void setRuleEditor(AddRuleForm &editor, const Rule &rule);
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
