#include "ads_widget_fixture.h"
#include "ADS/widgets/mainwindow.h"
#include "Policy/adapters/sqlite/dbmanager.h"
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

void setRuleEditor(AddRuleForm &editor, const SqliteRuleRow &rule) {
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
