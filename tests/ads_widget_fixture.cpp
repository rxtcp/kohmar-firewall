#include "ads_widget_fixture.h"
#include "ADS/mainwindow.h"
#include "Common/dbmanager.h"
#include "Runtime/application.h"

#include <QCheckBox>
#include <QComboBox>
#include <QLineEdit>
#include <QPushButton>
#include <QSignalSpy>
#include <QSpinBox>
#include <QTableWidget>
#include <algorithm>

namespace ads_test {
QList<QHostAddress> rotatingAddresses;
QList<QHostAddress> secondHostAddresses;
bool temporaryDnsFailure = false;
std::function<void()> observeRotatingLookup;
} // namespace ads_test

using namespace ads_test;

// Name the linker wrappers explicitly while retaining the C++ calling convention.
std::optional<QList<QHostAddress>>
resolveNormally(QString host) asm("__real__ZN14AdressResolver7resolveE7QString");
std::optional<QList<QHostAddress>>
resolveForTest(QString host) asm("__wrap__ZN14AdressResolver7resolveE7QString");

std::optional<QList<QHostAddress>> resolveForTest(QString host) {
    if (host == "rotating.test") {
        if (observeRotatingLookup)
            observeRotatingLookup();
        if (temporaryDnsFailure)
            return std::nullopt;
        return rotatingAddresses;
    }
    if (host == "second.test")
        return secondHostAddresses;
    if (host == "alias.test")
        return QList<QHostAddress>{QHostAddress("192.0.2.90"), QHostAddress("192.0.2.92")};
    if (host == "source.test")
        return QList<QHostAddress>{QHostAddress("192.0.2.90"), QHostAddress("192.0.2.91")};
    if (host == "destination.test")
        return QList<QHostAddress>{QHostAddress("198.51.100.90"), QHostAddress("198.51.100.91")};
    if (host == "unresolved.test")
        return QList<QHostAddress>{};
    if (host == "temporary.test" || host == "ya.ru")
        return std::nullopt;
    return resolveNormally(host);
}

namespace ads_test {
Rule exampleRule() { return Rule{0, 1, "192.0.2.12", "-", 80, -1, 1, _DROP, "-", "-"}; }

bool copyDatabaseFixture() {
    return QDir().mkpath("../Common") &&
           QFile::copy(QStringLiteral(KOHMAR_SOURCE_DIR "/Common/db_firewall.sqlite"),
                       "../Common/db_firewall.sqlite");
}

bool executeSql(const QString &path, const QStringList &statements) {
    const QString name = "test-database-setup";
    bool ok;
    {
        auto db = QSqlDatabase::addDatabase("QSQLITE", name);
        db.setDatabaseName(path);
        db.setConnectOptions("QSQLITE_BUSY_TIMEOUT=0");
        ok = db.open();
        for (const auto &statement : statements)
            ok = ok && QSqlQuery(db).exec(statement);
    }
    QSqlDatabase::removeDatabase(name);
    return ok;
}

void answerMessageBox(int response, QString *text) {
    QTimer::singleShot(0, [=] {
        if (auto *box = qobject_cast<QMessageBox *>(QApplication::activeModalWidget())) {
            if (text)
                *text = box->text();
            if (auto *button = box->button(static_cast<QMessageBox::StandardButton>(response)))
                button->click();
            else
                box->done(response);
        }
    });
}

void setRuleEditor(AddRuleForm &editor, const Rule &rule) {
    const auto wildcard = [&](const char *name, bool value) {
        auto *check = editor.findChild<QCheckBox *>(name);
        if (check->isChecked() != value)
            check->click();
    };
    wildcard("checkBoxSrcAdrAny", rule.ip_src == "-");
    wildcard("checkBoxDstAAny", rule.ip_dest == "-");
    wildcard("checkBoxSrcPortAny", rule.port_src == -1);
    wildcard("checkBoxDstPortAny", rule.port_dest == -1);
    editor.findChild<QLineEdit *>("lineEditSrcAddr")->setText(rule.ip_src);
    editor.findChild<QLineEdit *>("lineEditDstAddr")->setText(rule.ip_dest);
    editor.findChild<QSpinBox *>("spinBoxSrcPort")->setValue(rule.port_src);
    editor.findChild<QSpinBox *>("spinBoxDstPort")->setValue(rule.port_dest);
    editor.findChild<QComboBox *>("comboBoxTrafficType")->setCurrentIndex(rule.in_out - 1);
    editor.findChild<QComboBox *>("comboBoxProtocol")->setCurrentIndex(rule.proto);
    editor.findChild<QComboBox *>("comboBoxAction")->setCurrentIndex(rule.action);
    editor.findChild<QPushButton *>("pushButtonOk")->click();
}

bool refreshAndWait(AdsApplication &application) {
    QSignalSpy finished(&application, &AdsApplication::savedPolicyRefreshed);
    application.synchronizePolicy(true);
    return finished.wait(2000);
}

bool applySettingsAndWait(MainWindow &window) {
    QSignalSpy finished(&window, &MainWindow::settingsApplied);
    return QMetaObject::invokeMethod(&window, "showSettings") && finished.wait(2000);
}

QStringList rowText(const QTableWidget &table, int row) {
    QStringList result;
    for (int column = 0; column < std::min(10, table.columnCount()); ++column)
        result << (table.item(row, column) ? table.item(row, column)->text() : QString());
    return result;
}
} // namespace ads_test
