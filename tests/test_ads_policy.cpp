#include "Runtime/adapters/capture_detection.h"
#include "Runtime/compose.h"
#include "Runtime/compose_adapters.h"
#include "Policy/application/automatic_rules.h"
#include "ADS/widgets/rules/addruleform.h"
#include "ADS/widgets/settings/ads_settings_dialog.h"
#include "ADS/widgets/alerts/alert_table.h"
#include "ADS/widgets/alerts/anomaly_frame.h"
#include "Detection/application/detector_training.h"
#include "ADS/widgets/training/learning_flow_dialog.h"
#include "ADS/widgets/training/learning_tcp_dialog.h"
#include "ADS/widgets/rules/rulesform.h"
#include "ADS/widgets/mainwindow.h"
#include "Policy/adapters/sqlite/sqlite_policy_store.h"
#include "Policy/adapters/netlink/netlink_policy_kernel.h"
#include "Policy/adapters/dns/policy_name_resolver.h"
#include "netlink_fixture.h"
#include "registered_detector_fixture.h"
#include "runtime_client_fixture.h"
#include "receiver_files.h"
#include "receiver_packet_fixture.h"

#include <QtTest>
#include <QAbstractButton>
#include <QAction>
#include <algorithm>
#include <QCheckBox>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QElapsedTimer>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QPushButton>
#include <QRadioButton>
#include <QSpinBox>
#include <QStatusBar>
#include <QLockFile>
#include <type_traits>
#include <QJsonArray>
#include <QJsonDocument>
#include <QScopedValueRollback>
#include <QSemaphore>
#include <QTableWidget>
#include <QSlider>
#include <QTimer>
#include <csignal>
#include <linux/genetlink.h>
#include <sys/resource.h>
#include <thread>

#include "ads_widget_fixture.h"

using namespace ads_test;

namespace {
const PolicyOperations &editorPolicy() {
    static const PolicyOperations policy(sqlitePolicyStore(), {}, &systemNameResolver());
    return policy;
}
} // namespace

namespace {
rule_table::Row projectedRule(const SqliteRuleRow &rule) {
    return rule_table::project(policy::ResolvedRule{
        {{rule.id_rule}, {rule.priority}, *parseRuleMatch(rule)}, rule.host_name_src, rule.host_name_dest});
}
} // namespace

class AdsPolicyTest : public QObject {
    Q_OBJECT

private slots:
  void applicationStopWaitsForAnAcceptedDnsRule() {
      TemporaryWorkingDirectory directory;
      QVERIFY(directory.enter());
      QVERIFY(writeReceiverFiles(receiverSettings));
      QScopedValueRollback addresses(rotatingAddresses, {QHostAddress("192.0.2.90")});
      QSemaphore resolving, resume;
      QScopedValueRollback observer(observeRotatingLookup, std::function<void()>([&] {
                                        resolving.release();
                                        resume.tryAcquire(1, 1500);
                                    }));
      NetlinkFixture link;
      link.trackRules = true;
      PacketReceiver capture;
      const auto application = bindAdsApplication(capture, &link.manager());
      auto create = runtime_client_fixture::manualRule;
      create.match.source.reset();
      create.sourceName = "rotating.test";
      auto client = std::make_unique<QObject>();
      bool notified = false;
      QVERIFY(application->submitPolicyChange(QList<policy::CreateRule>{create}, *client,
                                              [&](const auto &) { notified = true; }));
      QVERIFY(resolving.tryAcquire(1, 1000));
      client.reset();
      std::jthread unblock([&] {
          QThread::msleep(25);
          resume.release();
      });
      QElapsedTimer elapsed;
      elapsed.start();
      application->stop();
      QVERIFY(elapsed.elapsed() < 1500);
      QCOMPARE(link.savedRules.size(), 1);
      const auto persisted = readPolicyRows(nullptr, false);
      QCOMPARE(persisted.size(), 1);
      QCOMPARE(persisted.first().host_name_src, QString("rotating.test"));
      QCoreApplication::processEvents();
      QVERIFY(!notified);
  }

    void rejectedManualRuleDoesNotEnterTheDatabaseOrGrid() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter("ADS"));
        QVERIFY(copyDatabaseFixture());
        NetlinkFixture link;
        link.acknowledgement = false;
        QList<rule_table::Row> users;
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&link.manager()));
        RulesForm form(nullptr, users, operations);
        form.show();
        auto *add = form.findChild<QPushButton *>("addRuleButton");
        add->setFocus();
        QTRY_VERIFY(add->hasFocus());
        QPointer<AddRuleForm> dialog;
        bool opened = false;
        answerRuleEditor([&](AddRuleForm &editor) {
            opened = true;
            dialog = &editor;
            setRuleEditor(editor, exampleRule());
        });
        QTest::keyClick(add, Qt::Key_Space);
        QVERIFY(opened);
        QTRY_VERIFY(!form.isOperationActive());
        QVERIFY(dialog.isNull());
        QCOMPARE(users.size(), 0);
        QCOMPARE(form.findChild<QTableWidget *>("savedRulesTable")->rowCount(), 0);
        auto saved = readPolicyRows();
        for (auto &rule : saved)
            QVERIFY(rule.ip_src != exampleRule().ip_src);
    }

    void rejectedSnapshotKeepsEveryAddressOfTheDnsRuleOutOfBothStores() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter("ADS"));
        QVERIFY(copyDatabaseFixture());
        NetlinkFixture link;
        link.refuseRequest = 1;
        QList<rule_table::Row> users;
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&link.manager()),
                                    &systemNameResolver());
        RulesForm form(nullptr, users, operations);
        SqliteRuleRow rule = exampleRule();
        rule.ip_src = "source.test";
        answerRuleEditor([&](AddRuleForm &editor) { setRuleEditor(editor, rule); });
        form.findChild<QPushButton *>("addRuleButton")->click();
        QTRY_VERIFY(!form.isOperationActive());
        QVERIFY(users.isEmpty());
        QCOMPARE(link.sentCommands().size(), 1);
        QCOMPARE(link.sentCommands().first().action, REPLACE_SAVED_RULES_COMMAND);
        QVERIFY(link.savedRules.isEmpty());
        const auto stored = operations.readSaved(false);
        QVERIFY(stored.loaded());
        QVERIFY(stored.rules.isEmpty());
    }

    void rejectedPauseKeepsThePreviousActionAndCanBeRetried() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        NetlinkFixture link;
        PacketReceiver receiver;
        const auto runtime = bindAdsApplication(receiver, &link.manager());
        auto &application = *runtime;
        MainWindow window(nullptr, application);
        auto *action = window.findChild<QAction *>("run_stop_action");
        QVERIFY(action);
        QVERIFY(window.findChild<QMenu *>("menu_3")->actions().contains(action));
        link.clearSentCommands();
        link.acknowledgement = false;
        action->trigger();
        QTRY_VERIFY(action->isEnabled());
        QCOMPARE(action->text(), QString("Pause"));
        QCOMPARE(link.sentCommands().first().action, PAUSE_COMMAND);
        link.clearSentCommands();
        link.acknowledgement = true;
        action->trigger();
        QTRY_COMPARE(action->text(), QString("Continue"));
        QCOMPARE(link.sentCommands().first().action, PAUSE_COMMAND);
        link.clearSentCommands();
        action->trigger();
        QTRY_COMPARE(action->text(), QString("Pause"));
        QCOMPARE(link.sentCommands().first().action, START_COMMAND);
    }

    void pauseReadsInitialAndUnacknowledgedKernelStateAndReportsInactiveHooks() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        NetlinkFixture link;
        link.firewall.enabled = 0;
        PacketReceiver receiver;
        const auto runtime = bindAdsApplication(receiver, &link.manager());
        auto &application = *runtime;
        MainWindow window(nullptr, application);
        auto *action = window.findChild<QAction *>("run_stop_action");
        QCOMPARE(action->text(), QString("Continue"));
        link.lostReplies = 1;
        action->trigger();
        QTRY_COMPARE(action->text(), QString("Pause"));
        QCOMPARE(link.firewall.enabled, 1u);
        link.firewall.hooks_active = 0;
        application.refreshFirewallStatus();
        QTRY_VERIFY(!action->isEnabled());
    }

    void ruleStatusShowsMatchesShadowingAndDisabledFiltering() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        SqliteRuleRow allow = exampleRule();
        allow.ip_src = "-";
        allow.port_src = -1;
        allow.action = _ACCEPT;
        QVERIFY(insertRule(allow));
        NetlinkFixture link;
        link.dynamicRules.append({-2, 1, 0xc0000201, 80, 0, -1, 1, _DROP, ADS_RULE_ANY_DESTINATION});
        link.packetsMatched[allow.id_rule] = 18;
        PacketReceiver receiver;
        const auto runtime = bindAdsApplication(receiver, &link.manager());
        auto &application = *runtime;
        MainWindow window(nullptr, application);
        window.findChild<QAction *>("rules")->trigger();
        auto *form = window.findChild<RulesForm *>();
        auto *saved = form->findChild<QTableWidget *>("savedRulesTable");
        auto *dynamic = form->findChild<QTableWidget *>("automaticRulesTable");
        QCOMPARE(saved->item(0, 10)->text(), QString("18 packets matched"));
        QCOMPARE(dynamic->item(0, 10)->text(), QString("Covered by rule %1").arg(allow.id_rule));
        QVERIFY(!dynamic->item(0, 0)->flags().testFlag(Qt::ItemIsEditable));
        const QList<QPair<AdsFirewallState, QString>> states{
            {{0, 1, 1, 0, 1}, "Filtering disabled"},
            {{1, 1, 1, 0, 0}, "Firewall hooks inactive"},
            {{1, 0, 1, 0, 1}, "Filtering paused"},
            {{1, 1, 0, 0, 1}, "Waiting for saved policy"},
        };
        for (const auto &[state, expected] : states) {
            link.firewall = state;
            application.refreshFirewallStatus();
            QTRY_COMPARE(dynamic->item(0, 10)->text(), expected);
        }
        link.firewall = {1, 1, 1, 0, 1};
        link.savedListUnreachable = true;
        application.refreshFirewallStatus();
        QTRY_COMPARE(dynamic->item(0, 10)->text(), QString("Kernel status unavailable"));
        link.savedListUnreachable = false;
        link.savedRules.clear();
        application.refreshFirewallStatus();
        QTRY_COMPARE(saved->item(0, 10)->text(), QString("Awaiting kernel synchronization"));
        QCOMPARE(dynamic->item(0, 10)->text(), QString("0 packets matched"));
    }

    void firewallStatusReturnsToTheEventLoopBeforeTheKernelResponds() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        NetlinkFixture link;
        PacketReceiver receiver;
        const auto runtime = bindAdsApplication(receiver, &link.manager());
        auto &application = *runtime;
        MainWindow window(nullptr, application);
        auto *action = window.findChild<QAction *>("run_stop_action");
        QVERIFY(action->isEnabled());
        link.firewall.hooks_active = 0;
        link.waitForFirewallReply = true;
        application.refreshFirewallStatus();
        QVERIFY(link.awaitingReply.tryAcquire(1, 1000));
        const bool stillUsable = action->isEnabled();
        link.continueReply.release();
        QVERIFY(stillUsable);
        QTRY_VERIFY(!action->isEnabled());
    }

    void pauseRequestedDuringAStatusReadIsAppliedAfterThatRead() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        NetlinkFixture link;
        PacketReceiver receiver;
        const auto runtime = bindAdsApplication(receiver, &link.manager());
        auto &application = *runtime;
        MainWindow window(nullptr, application);
        auto *action = window.findChild<QAction *>("run_stop_action");
        QCOMPARE(action->text(), QString("Pause"));
        link.waitForFirewallReply = true;
        application.refreshFirewallStatus();
        QVERIFY(link.awaitingReply.tryAcquire(1, 1000));
        action->trigger();
        link.continueReply.release(2);
        QTRY_COMPARE(action->text(), QString("Continue"));
        QCOMPARE(link.firewall.enabled, 0u);
        QVERIFY(action->isEnabled());
    }

    void lostRepliesReconcileAddEditAndDeleteAcrossTheGridDatabaseAndKernel() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter("ADS"));
        QVERIFY(copyDatabaseFixture());
        NetlinkFixture link;
        link.trackRules = true;
        QList<rule_table::Row> users;
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&link.manager()));
        RulesForm form(nullptr, users, operations);
        auto *table = form.findChild<QTableWidget *>("savedRulesTable");
        auto expected = exampleRule();
        link.lostReplies = 2;
        answerRuleEditor([&](AddRuleForm &editor) { setRuleEditor(editor, expected); });
        form.findChild<QPushButton *>("addRuleButton")->click();
        QTRY_VERIFY(!form.isOperationActive());
        QCOMPARE(table->rowCount(), 1);
        const int id = table->item(0, 0)->text().toInt();
        QVERIFY(id > 0);
        QCOMPARE(link.savedRules.size(), 1);
        QCOMPARE(link.savedRules.first().id_rule, id);
        QCOMPARE(link.sentCommands().last().action, GET_FIREWALL_STATE_COMMAND);

        table->setCurrentCell(0, 1);
        expected.port_dest = 443;
        link.lostReplies = 2;
        answerRuleEditor([&](AddRuleForm &editor) { setRuleEditor(editor, expected); });
        form.findChild<QPushButton *>("editRuleButton")->click();
        QTRY_VERIFY(!form.isOperationActive());
        QCOMPARE(table->item(0, 0)->text().toInt(), id);
        QCOMPARE(table->item(0, 5)->text(), QString("443"));
        QCOMPARE(link.savedRules.first().dest_port, 443);
        QCOMPARE(link.sentCommands().last().action, GET_FIREWALL_STATE_COMMAND);
        auto edited = readPolicyRows();
        const auto row = std::find_if(edited.cbegin(), edited.cend(),
                                      [id](const SqliteRuleRow &r) { return r.id_rule == id; });
        const int savedPort = row == edited.cend() ? -1 : row->port_dest;
        QCOMPARE(savedPort, 443);

        table->setCurrentCell(0, 1);
        link.lostReplies = 2;
        answerMessageBox();
        form.findChild<QPushButton *>("removeRuleButton")->click();
        QTRY_VERIFY(!form.isOperationActive());
        QCOMPARE(table->rowCount(), 0);
        QVERIFY(users.isEmpty());
        QVERIFY(link.savedRules.isEmpty());
        QCOMPARE(link.sentCommands().last().action, GET_FIREWALL_STATE_COMMAND);
        auto after = readPolicyRows();
        const bool persisted = std::any_of(after.cbegin(), after.cend(),
                                           [id](const SqliteRuleRow &r) { return r.id_rule == id; });
        QVERIFY(!persisted);
    }

    void startupAndRefreshHoldThePolicyLockUntilKernelPublication() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        SqliteRuleRow original = exampleRule();
        QVERIFY(insertRule(original));
        NetlinkFixture link;
        int blockedWrites = 0;
        link.observeReplacement = [&] {
            SqliteRuleRow concurrent = original;
            concurrent.port_dest = 443;
            if (!insertRule(concurrent))
                ++blockedWrites;
        };
        PacketReceiver receiver;
        const auto runtime = bindAdsApplication(receiver, &link.manager());
        auto &application = *runtime;
        MainWindow window(nullptr, application);
        QCOMPARE(blockedWrites, 1);
        QVERIFY(refreshAndWait(application));
        QCOMPARE(blockedWrites, 2);
        QCOMPARE(link.savedRules.size(), 1);
        QCOMPARE(link.savedRules.first().id_rule, original.id_rule);
    }

    void manualRuleWriteLeavesTheWindowInteractiveWhileWaitingForNetlink() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        NetlinkFixture link;
        link.waitForReplacementReply = true;
        QList<rule_table::Row> users;
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&link.manager()));
        RulesForm form(nullptr, users, operations);
        answerRuleEditor([&](AddRuleForm &editor) { setRuleEditor(editor, exampleRule()); });
        form.findChild<QPushButton *>("addRuleButton")->click();
        const bool sent = link.awaitingReply.tryAcquire(1, 2000);
        const bool stillWorking = form.isOperationActive();
        auto *tabs = form.findChild<QTabWidget *>("ruleTabs");
        tabs->setCurrentIndex(1);
        link.continueReply.release();
        QVERIFY(sent);
        QVERIFY(stillWorking);
        QCOMPARE(tabs->currentIndex(), 1);
        QTRY_VERIFY(!form.isOperationActive());
        QCOMPARE(users.size(), 1);
    }

    void failedEditAndDeleteKeepConfirmedRuleInBothStores() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter("ADS"));
        QVERIFY(copyDatabaseFixture());
        SqliteRuleRow saved = exampleRule();
        insertRule(saved);
        QList<rule_table::Row> users{projectedRule(saved)};
        NetlinkFixture link;
        link.acknowledgement = false;
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&link.manager()));
        RulesForm form(nullptr, users, operations);
        auto *table = form.findChild<QTableWidget *>("savedRulesTable");
        table->setCurrentCell(0, 1);
        const auto row = rowText(*table, 0);
        auto edited = saved;
        edited.port_dest = 443;
        answerRuleEditor([&](AddRuleForm &editor) { setRuleEditor(editor, edited); });
        form.findChild<QPushButton *>("editRuleButton")->click();
        QTRY_VERIFY(!form.isOperationActive());
        QCOMPARE(rowText(*table, 0), row);
        answerMessageBox();
        form.findChild<QPushButton *>("removeRuleButton")->click();
        QTRY_VERIFY(!form.isOperationActive());
        QCOMPARE(users.size(), 1);
        QCOMPARE(rowText(*table, 0), row);
        auto stored = readPolicyRows();
        QCOMPARE(stored.first().id_rule, saved.id_rule);
        QCOMPARE(stored.first().port_dest, -1);
    }

    void restoredAllowAndDenyAreSentInCreationOrder() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter("ADS"));
        QVERIFY(copyDatabaseFixture());
        QVERIFY(writeReceiverFiles(receiverSettings));
        SqliteRuleRow deny = exampleRule(), allow = deny;
        allow.action = _ACCEPT;
        insertRule(deny);
        insertRule(allow);
        NetlinkFixture link;
        PacketReceiver receiver;
        const auto runtime = bindAdsApplication(receiver, &link.manager());
        auto &application = *runtime;
        MainWindow window(nullptr, application);
        QList<int> ids;
        for (const auto &rule : link.savedRules)
            ids << rule.id_rule;
        QCOMPARE(ids, (QList<int>{deny.id_rule, allow.id_rule}));
        QCOMPARE(link.sentCommands().first().action, REPLACE_SAVED_RULES_COMMAND);
    }

    void ruleEditorStoresNumericAddressesAndWildcardSentinels() {
        AddRuleForm form(nullptr, editorPolicy());
        auto *source = form.findChild<QLineEdit *>("lineEditSrcAddr");
        source->setText(" 192.0.2.12 ");
        form.findChild<QCheckBox *>("checkBoxDstAAny")->click();
        form.findChild<QCheckBox *>("checkBoxSrcPortAny")->click();
        auto *destination = form.findChild<QLineEdit *>("lineEditDstAddr");
        QVERIFY(!destination->isEnabled());
        form.findChild<QSpinBox *>("spinBoxDstPort")->setValue(443);
        form.findChild<QComboBox *>("comboBoxTrafficType")->setCurrentIndex(1);
        form.findChild<QComboBox *>("comboBoxProtocol")->setCurrentIndex(1);
        form.findChild<QComboBox *>("comboBoxAction")->setCurrentIndex(1);
        form.findChild<QPushButton *>("pushButtonOk")->click();
        QCOMPARE(form.result(), int(QDialog::Accepted));
        const auto rules = form.takeAdditions();
        QCOMPARE(rules.size(), 1);
        const auto rule = toSqliteRow(rules.first());
        QCOMPARE(rule.in_out, 2u);
        QCOMPARE(rule.ip_src, QString("192.0.2.12"));
        QCOMPARE(rule.ip_dest, QString("-"));
        QCOMPARE(rule.port_src, -1);
        QCOMPARE(rule.port_dest, 443);
        QCOMPARE(rule.proto, 1u);
        QCOMPARE(rule.action, 1u);
        QCOMPARE(rule.host_name_src, QString("-"));
    }

    void ruleEditorExpandsHostAddresses_data() {
        QTest::addColumn<QString>("source");
        QTest::addColumn<QString>("destination");
        QTest::addColumn<QStringList>("expected");
        QTest::newRow("source") << QString("source.test") << QString("198.51.100.10")
            << QStringList{"192.0.2.90 / 198.51.100.10", "192.0.2.91 / 198.51.100.10"};
        QTest::newRow("destination") << QString("192.0.2.10") << QString("destination.test")
            << QStringList{"192.0.2.10 / 198.51.100.90", "192.0.2.10 / 198.51.100.91"};
        QTest::newRow("both") << QString("source.test") << QString("destination.test")
            << QStringList{"192.0.2.90 / 198.51.100.90", "192.0.2.90 / 198.51.100.91",
                           "192.0.2.91 / 198.51.100.90", "192.0.2.91 / 198.51.100.91"};
    }

    void ruleEditorExpandsHostAddresses() {
        QFETCH(QString, source);
        QFETCH(QString, destination);
        QFETCH(QStringList, expected);
        AddRuleForm form(nullptr, editorPolicy());
        form.findChild<QLineEdit *>("lineEditSrcAddr")->setText(source);
        form.findChild<QLineEdit *>("lineEditDstAddr")->setText(destination);
        form.findChild<QPushButton *>("pushButtonOk")->click();
        QTRY_COMPARE(form.result(), int(QDialog::Accepted));

        QStringList actual;
        for (const auto &criteria : form.takeAdditions()) {
            const auto rule = toSqliteRow(criteria);
            QCOMPARE(rule.host_name_src, source.endsWith(".test") ? source : QString("-"));
            QCOMPARE(rule.host_name_dest, destination.endsWith(".test") ? destination : QString("-"));
            actual << rule.ip_src + " / " + rule.ip_dest;
        }
        QCOMPARE(form.result(), int(QDialog::Accepted));
        QCOMPARE(actual, expected);
    }

    void ruleEditorReportsWhichAddressCouldNotBeResolved_data() {
        QTest::addColumn<QString>("source");
        QTest::addColumn<QString>("destination");
        QTest::addColumn<QString>("expectedMessage");
        QTest::newRow("source") << QString("unresolved.test") << QString("198.51.100.10")
            << QString("Source address: no such address!");
        QTest::newRow("destination") << QString("192.0.2.10") << QString("unresolved.test")
            << QString("Dst address: no such address!");
        QTest::newRow("empty-source") << QString("") << QString("198.51.100.10")
            << QString("Source address is incorrect!");
        QTest::newRow("empty-destination") << QString("192.0.2.10") << QString("")
            << QString("Dst address is incorrect!");
    }

    void ruleEditorReportsWhichAddressCouldNotBeResolved() {
        QFETCH(QString, source);
        QFETCH(QString, destination);
        QFETCH(QString, expectedMessage);
        AddRuleForm form(nullptr, editorPolicy());
        form.findChild<QLineEdit *>("lineEditSrcAddr")->setText(source);
        form.findChild<QLineEdit *>("lineEditDstAddr")->setText(destination);
        QString message;
        QTimer answer;
        connect(&answer, &QTimer::timeout, &form, [&message] {
            if (auto *box = qobject_cast<QMessageBox *>(QApplication::activeModalWidget())) {
                message = box->text();
                box->accept();
            }
        });
        answer.start(1);
        form.findChild<QPushButton *>("pushButtonOk")->click();
        QTRY_COMPARE(message, expectedMessage);
        QVERIFY(form.takeAdditions().isEmpty());
        QCOMPARE(form.result(), int(QDialog::Rejected));
        QCOMPARE(message, expectedMessage);
    }

    void editingRejectsNonNumericAddressAndCancelRetainsRule() {
        SqliteRuleRow rule = exampleRule();
        AddRuleForm form(nullptr, editorPolicy(), policy::EditRule{{rule.id_rule}, *ruleCriteria(rule)});
        QCOMPARE(form.findChild<QLineEdit *>("lineEditSrcAddr")->text(), rule.ip_src);
        QVERIFY(!form.findChild<QLineEdit *>("lineEditDstAddr")->isEnabled());
        QVERIFY(!form.findChild<QSpinBox *>("spinBoxDstPort")->isEnabled());
        form.findChild<QLineEdit *>("lineEditSrcAddr")->setText("localhost");
        QString message;
        answerMessageBox(QMessageBox::Ok, &message);
        form.findChild<QPushButton *>("pushButtonOk")->click();
        QVERIFY(message.contains("Source IP specified is incorrect"));
        form.findChild<QPushButton *>("pushButtonCancel")->click();
        QCOMPARE(form.result(), int(QDialog::Rejected));
        QCOMPARE(toSqliteRow(form.editedRule()->criteria).ip_src, QString("192.0.2.12"));
        QVERIFY(form.takeAdditions().isEmpty());
    }

    void editingReturnsTheUpdatedCommandWithItsOriginalId() {
        SqliteRuleRow rule = exampleRule();
        rule.id_rule = 7;
        AddRuleForm form(nullptr, editorPolicy(), policy::EditRule{{rule.id_rule}, *ruleCriteria(rule)});
        auto *wildcard = form.findChild<QCheckBox *>("checkBoxDstAAny");
        wildcard->click();
        auto *destination = form.findChild<QLineEdit *>("lineEditDstAddr");
        QVERIFY(destination->isEnabled());
        destination->setText("198.51.100.7");
        form.findChild<QPushButton *>("pushButtonOk")->click();
        QCOMPARE(form.result(), int(QDialog::Accepted));
        QVERIFY(form.takeAdditions().isEmpty());
        QCOMPARE(form.editedRule()->id.value, 7);
        QCOMPARE(toSqliteRow(form.editedRule()->criteria).ip_dest, QString("198.51.100.7"));
    }

    void overlappingAddressListsKeepIndependentDnsSelectors() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QList<rule_table::Row> users;
        NetlinkFixture link;
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&link.manager()),
                                    &systemNameResolver());
        RulesForm form(nullptr, users, operations);
        for (const QString &source : {QStringLiteral("192.0.2.90"), QStringLiteral("source.test"),
                                      QStringLiteral("alias.test")}) {
            SqliteRuleRow rule = exampleRule();
            rule.ip_src = source;
            answerRuleEditor([&](AddRuleForm &editor) { setRuleEditor(editor, rule); });
            form.findChild<QPushButton *>("addRuleButton")->click();
            QTRY_VERIFY(!form.isOperationActive());
        }
        QCOMPARE(users.size(), 5);
        QCOMPARE(link.savedRules.size(), 5);
        QCOMPARE(std::count_if(users.cbegin(), users.cend(),
                               [](const auto &row) {
                                   return row.criteria.match.source ==
                                          QHostAddress("192.0.2.90").toIPv4Address();
                               }),
                 3);
    }

    void dnsRefreshKeepsSurvivingIdsAndRemovesRetiredRulesFromKernel() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter("ADS"));
        QVERIFY(copyDatabaseFixture());
        QVERIFY(writeReceiverFiles(receiverSettings));
        SqliteRuleRow r = exampleRule();
        r.host_name_src = "rotating.test";
        rotatingAddresses = {QHostAddress("192.0.2.10"), QHostAddress("192.0.2.11"), QHostAddress("192.0.2.12")};
        QVERIFY(insertRule(r));
        auto previous = readPolicyRows();
        QMap<QString, int> ids;
        for (auto &rr : previous) {
            if (rr.host_name_src == r.host_name_src) {
                ids.insert(rr.ip_src, rr.id_rule);
                QVERIFY(modifyRule(rr)); // Accepting an unchanged editor keeps DNS tracking.
                QCOMPARE(rr.host_name_src, r.host_name_src);
            }
        }
        QCOMPARE(ids.size(), 3);
        // An explicitly removed address stays removed even while DNS still returns it.
        QVERIFY(eraseRule(ids["192.0.2.12"]));
        rotatingAddresses.removeFirst();
        NetlinkFixture link;
        link.savedRules.append({ids["192.0.2.10"], 1, 0, -1, 0, -1, 1, _DROP});
        PacketReceiver receiver;
        const auto runtime = bindAdsApplication(receiver, &link.manager());
        auto &application = *runtime;
        MainWindow window(nullptr, application);
        QCOMPARE(link.savedRules.size(), 1);
        QCOMPARE(link.savedRules.first().id_rule, ids["192.0.2.11"]);
    }

    void readOnlyLegacyDatabaseStillProvidesSavedRulesToTheWindow() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        QVERIFY(executeSql("db_firewall.sqlite", {
            "CREATE TABLE rule(id_rule, in_out, ip_src, ip_dest, port_src, port_dest, proto, action, dest_name, src_name)",
            "INSERT INTO rule VALUES(7,1,'-','-',-1,443,1,0,'-','-')"
        }));
        const auto before = readFile("db_firewall.sqlite");
        QVERIFY(QFile::setPermissions("db_firewall.sqlite", QFileDevice::ReadOwner | QFileDevice::ReadUser));
        if (QFileInfo("db_firewall.sqlite").isWritable())
            QSKIP("the test account can write a read-only file");
        NetlinkFixture link;
        PacketReceiver receiver;
        const auto runtime = bindAdsApplication(receiver, &link.manager());
        auto &application = *runtime;
        MainWindow window(nullptr, application);
        QCOMPARE(link.savedRules.size(), 1);
        QCOMPARE(link.savedRules.first().id_rule, 7);
        QCOMPARE(readFile("db_firewall.sqlite"), before);
    }

    void savedPolicyRestoresEvenWhenReadingAutomaticRulesFails() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        SqliteRuleRow saved = exampleRule();
        QVERIFY(insertRule(saved));
        NetlinkFixture link;
        link.dynamicListUnreachable = true;
        PacketReceiver receiver;
        const auto runtime = bindAdsApplication(receiver, &link.manager());
        auto &application = *runtime;
        MainWindow window(nullptr, application);
        QCOMPARE(link.savedRules.size(), 1);
        QCOMPARE(link.savedRules.first().id_rule, saved.id_rule);
        QCOMPARE(link.sentCommands().first().action, REPLACE_SAVED_RULES_COMMAND);
    }

    void refreshReplacesSwappedDnsAddressesInOneSnapshot() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        SqliteRuleRow first = exampleRule(), second = first;
        second.ip_src = "192.0.2.13";
        first.host_name_src = "rotating.test";
        second.host_name_src = "second.test";
        rotatingAddresses = {QHostAddress(first.ip_src)};
        secondHostAddresses = {QHostAddress(second.ip_src)};
        QVERIFY(insertRules({first, second}));
        NetlinkFixture link;
        PacketReceiver receiver;
        const auto runtime = bindAdsApplication(receiver, &link.manager());
        auto &application = *runtime;
        MainWindow window(nullptr, application);
        std::swap(rotatingAddresses, secondHostAddresses);
        link.clearSentCommands();
        QVERIFY(refreshAndWait(application));
        const auto sent = link.sentCommands();
        QCOMPARE(std::count_if(sent.cbegin(), sent.cend(), [](const auto &command) {
            return command.action == REPLACE_SAVED_RULES_COMMAND;
        }), 1);
        QCOMPARE(link.savedRules.size(), 2);
        QVERIFY(link.savedRules.first().id_rule > second.id_rule);
        QVERIFY(link.savedRules.last().id_rule > second.id_rule);
        QCOMPARE(link.savedRules.first().src_ip, QHostAddress(second.ip_src).toIPv4Address());
        QCOMPARE(link.savedRules.last().src_ip, QHostAddress(first.ip_src).toIPv4Address());
    }

    void dnsRefreshLeavesTheDatabaseWritableWhileResolvingNames() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        SqliteRuleRow named = exampleRule(), literal = named;
        named.host_name_src = "rotating.test";
        literal.ip_src = "-";
        rotatingAddresses = {QHostAddress(named.ip_src)};
        QVERIFY(insertRules({named, literal}));
        QSemaphore resolving, continueLookup;
        NetlinkFixture link;
        PacketReceiver receiver;
        const QScopedValueRollback resetLookup(observeRotatingLookup);
        const auto runtime = bindAdsApplication(receiver, &link.manager());
        auto &application = *runtime;
        MainWindow window(nullptr, application);
        observeRotatingLookup = [&] {
            resolving.release();
            continueLookup.tryAcquire(1, 2000);
        };
        QSignalSpy completed(&application, &AdsApplication::savedPolicyRefreshed);
        application.synchronizePolicy(true);
        const bool reachedDns = resolving.tryAcquire(1, 1000);
        const bool written = executeSql("db_firewall.sqlite", {
            QString("UPDATE rule SET port_dest=443 WHERE id_rule=%1").arg(literal.id_rule)
        });
        continueLookup.release();
        const bool finished = !completed.isEmpty() || completed.wait(3000);
        QVERIFY(reachedDns);
        QVERIFY(finished);
        QVERIFY(written);
        QCOMPARE(link.savedRules.size(), 2);
        QCOMPARE(link.savedRules.last().id_rule, literal.id_rule);
        QCOMPARE(link.savedRules.last().dest_port, 443);
    }

    void newDnsAddressKeepsTheSelectorsPriorityOverALaterAllow() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        SqliteRuleRow deny = exampleRule(), allow = deny;
        deny.host_name_src = "rotating.test";
        allow.ip_src = "-";
        allow.action = _ACCEPT;
        rotatingAddresses = {QHostAddress(deny.ip_src)};
        QVERIFY(insertRules({deny, allow}));
        NetlinkFixture link;
        PacketReceiver receiver;
        const auto runtime = bindAdsApplication(receiver, &link.manager());
        auto &application = *runtime;
        MainWindow window(nullptr, application);
        rotatingAddresses.append(QHostAddress("192.0.2.13"));
        QVERIFY(refreshAndWait(application));
        QCOMPARE(link.savedRules.size(), 3);
        QCOMPARE(link.savedRules.at(0).id_rule, deny.id_rule);
        QVERIFY(link.savedRules.at(1).id_rule > allow.id_rule);
        QCOMPARE(link.savedRules.at(1).action, unsigned(_DROP));
        QCOMPARE(link.savedRules.at(2).id_rule, allow.id_rule);
    }

    void authoritativeEmptyDnsAnswerRemovesAddressesAndTheSelectorCanBeDeleted() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        SqliteRuleRow saved = exampleRule();
        saved.host_name_src = "rotating.test";
        rotatingAddresses = {QHostAddress(saved.ip_src)};
        QVERIFY(insertRule(saved));
        NetlinkFixture link;
        PacketReceiver receiver;
        const auto runtime = bindAdsApplication(receiver, &link.manager());
        auto &application = *runtime;
        MainWindow window(nullptr, application);
        window.findChild<QAction *>("rules")->trigger();
        auto *form = window.findChild<RulesForm *>();
        auto *grid = form->findChild<QTableWidget *>("savedRulesTable");
        temporaryDnsFailure = true;
        QVERIFY(refreshAndWait(application));
        temporaryDnsFailure = false;
        QCOMPARE(link.savedRules.size(), 1);
        rotatingAddresses.clear();
        QVERIFY(refreshAndWait(application));
        QVERIFY(link.savedRules.isEmpty());
        QCOMPARE(grid->rowCount(), 1);
        QCOMPARE(grid->item(0, 2)->text(), QString("Unresolved"));
        grid->setCurrentCell(0, 2);
        answerMessageBox();
        form->findChild<QPushButton *>("removeRuleButton")->click();
        QTRY_VERIFY(!form->isOperationActive());
        QCOMPARE(grid->rowCount(), 0);
        rotatingAddresses = {QHostAddress(saved.ip_src)};
        QVERIFY(refreshAndWait(application));
        QVERIFY(link.savedRules.isEmpty());
        QCOMPARE(grid->rowCount(), 0);
    }

    void corruptedPolicyIsRejectedWithoutReplacingTheActiveSnapshot_data() {
        QTest::addColumn<QString>("assignment");
        QTest::newRow("non-positive-id") << QString("id_rule=0");
        QTest::newRow("unknown-direction") << QString("in_out=3");
        QTest::newRow("empty-source-port") << QString("port_src=''");
        QTest::newRow("negative-destination-port") << QString("port_dest=-2");
        QTest::newRow("oversized-destination-port") << QString("port_dest=65536");
        QTest::newRow("unknown-protocol") << QString("proto=4");
        QTest::newRow("text-verdict") << QString("action='invalid'");
        QTest::newRow("unknown-numeric-verdict") << QString("action=2");
        QTest::newRow("ipv6-source") << QString("ip_src='2001:db8::1'");
        QTest::newRow("empty-destination") << QString("ip_dest=''");
        QTest::newRow("invalid-priority") << QString("priority=-1");
        QTest::newRow("icmp-source-port") << QString("proto=3, port_src=1, port_dest=-1");
        QTest::newRow("icmp-destination-port") << QString("proto=3, port_src=-1, port_dest=1");
    }

    void corruptedPolicyIsRejectedWithoutReplacingTheActiveSnapshot() {
        QFETCH(QString, assignment);
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter("ADS"));
        QVERIFY(writeReceiverFiles(receiverSettings));
        NetlinkFixture link;
        const PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&link.manager()));
        const auto created = operations.add({*ruleCriteria(exampleRule())});
        QVERIFY(created.persisted);
        const auto rule = toSqliteRow(created.rows.first());
        QCOMPARE(link.savedRules.size(), 1);
        QVERIFY(executeSql("db_firewall.sqlite", {"UPDATE rule SET " + assignment}));
        bool ok = true;
        auto loaded = readPolicyRows(&ok);
        const auto count = loaded.size();
        QVERIFY(!ok);
        QCOMPARE(count, 0);

        QList<SqliteRuleRow> previous{rule};
        const auto corruptedDb = readFile("db_firewall.sqlite");
        QVERIFY(!readBootRows("db_firewall.sqlite", previous));
        QCOMPARE(previous.size(), 1);
        QCOMPARE(previous.first().id_rule, rule.id_rule);
        QCOMPARE(readFile("db_firewall.sqlite"), corruptedDb);

        link.clearSentCommands();
        PacketReceiver receiver;
        const auto runtime = bindAdsApplication(receiver, &link.manager());
        auto &application = *runtime;
        MainWindow window(nullptr, application);
        QVERIFY(window.statusBar()->currentMessage().contains("Could not load"));
        const auto sent = link.sentCommands();
        QVERIFY(std::none_of(sent.cbegin(), sent.cend(), [](const auto &command) {
            return command.action == REPLACE_SAVED_RULES_COMMAND;
        }));
        QCOMPARE(link.savedRules.size(), 1);
        QCOMPARE(link.savedRules.first().id_rule, rule.id_rule);
    }

    void savedPolicyIsRetriedAfterTheKernelBecomesAvailable() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        SqliteRuleRow rule = exampleRule();
        QVERIFY(insertRule(rule));
        NetlinkFixture link;
        link.failSend = true;
        PacketReceiver receiver;
        const auto runtime = bindAdsApplication(receiver, &link.manager());
        auto &application = *runtime;
        MainWindow window(nullptr, application);
        application.startMonitoring();
        QVERIFY(link.savedRules.isEmpty());
        QVERIFY(!window.findChild<QAction *>("run_stop_action")->isEnabled());
        link.failSend = false;
        QSignalSpy synchronization(&application, &AdsApplication::savedPolicyRefreshed);
        QVERIFY(synchronization.wait(5000));
        QCOMPARE(link.savedRules.size(), 1);
        QCOMPARE(link.savedRules.first().id_rule, rule.id_rule);
        QTRY_VERIFY(window.findChild<QAction *>("run_stop_action")->isEnabled());
    }

    void pendingPolicyDoesNotHideLaterFirewallAndAutomaticRuleChanges() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        QVERIFY(insertRules({}));
        NetlinkFixture link;
        link.acknowledgement = false;
        PacketReceiver receiver;
        const auto runtime = bindAdsApplication(receiver, &link.manager());
        auto &application = *runtime;
        MainWindow window(nullptr, application);
        application.startMonitoring();
        auto *action = window.findChild<QAction *>("run_stop_action");
        QCOMPARE(action->text(), QString("Pause"));
        link.firewall.enabled = false;
        link.clearSentCommands();
        QTRY_COMPARE(action->text(), QString("Continue"));
        QTRY_VERIFY([](const auto &sent) {
            return std::any_of(sent.cbegin(), sent.cend(), [](const auto &request) {
                return request.action == GET_DYNAMIC_RULES_COMMAND;
            });
        }(link.sentCommands()));
    }

    void literalZeroAndAnyAddressRemainDistinctAcrossTheEditorAndKernel() {
        AddRuleForm editor(nullptr, editorPolicy());
        auto expected = exampleRule();
        expected.ip_src = "0.0.0.0";
        setRuleEditor(editor, expected);
        QCOMPARE(editor.result(), int(QDialog::Accepted));
        const auto additions = editor.takeAdditions();
        QCOMPARE(additions.size(), 1);
        auto rule = toSqliteRow(additions.first());
        rule.id_rule = -3;
        NetlinkFixture fixture;
        fixture.trackRules = true;
        QCOMPARE(fixture.manager().addAutomaticRule({{rule.id_rule}, *parseRuleMatch(rule)}),
                 policy::PublicationResult::Applied);
        QCOMPARE(fixture.sentCommands().last().source, QString("0.0.0.0"));
        QCOMPARE(fixture.sentCommands().last().addressFlags, ADS_RULE_ANY_DESTINATION);
        const auto loaded = fixture.manager().readAutomaticPolicy();
        QVERIFY(loaded);
        QCOMPARE(loaded->size(), 1u);
        QCOMPARE(loaded->front().match.source, std::optional<std::uint32_t>(0));
        QVERIFY(!loaded->front().match.destination);
    }

    void icmpRuleWithPortsIsRejectedBeforeItCanBeSaved() {
        AddRuleForm editor(nullptr, editorPolicy());
        auto rule = exampleRule();
        rule.proto = 3;
        QString message;
        answerMessageBox(QMessageBox::Ok, &message);
        setRuleEditor(editor, rule);
        QVERIFY(editor.takeAdditions().isEmpty());
        QVERIFY(message.contains("both ports"));
        NetlinkFixture fixture;
        rule.id_rule = -1;
        auto invalid = *parseRuleMatch(exampleRule());
        invalid.protocol = policy::Protocol::Icmp;
        QCOMPARE(fixture.manager().addAutomaticRule({{rule.id_rule}, invalid}),
                 policy::PublicationResult::Rejected);
        QVERIFY(fixture.sentCommands().isEmpty());
        rule.port_src = -1;
        setRuleEditor(editor, rule);
        QCOMPARE(editor.result(), int(QDialog::Accepted));
        QCOMPARE(editor.takeAdditions().size(), 1);
    }

    void mainWindowLoadsPersistedRulesAndUsesTheSuppliedManager() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter("ADS"));
        QVERIFY(copyDatabaseFixture());
        QVERIFY(writeReceiverFiles(receiverSettings));
        SqliteRuleRow persisted = exampleRule();
        insertRule(persisted);
        QVERIFY(persisted.id_rule > 0);
        NetlinkFixture fixture;
        PacketReceiver receiver;
        const auto runtime = bindAdsApplication(receiver, &fixture.manager());
        auto &application = *runtime;
        MainWindow window(nullptr, application);
        QVERIFY(!fixture.sentCommands().isEmpty());
        QCOMPARE(fixture.sentCommands().first().action, REPLACE_SAVED_RULES_COMMAND);
        QCOMPARE(fixture.savedRules.first().id_rule, persisted.id_rule);
        window.findChild<QAction *>("rules")->trigger();
        auto *form = window.findChild<RulesForm *>();
        QVERIFY(form);
        window.findChild<QAction *>("rules")->trigger();
        QCOMPARE(window.findChildren<RulesForm *>().size(), 1);
        auto *table = form->findChild<QTableWidget *>("savedRulesTable");
        QVERIFY(!table->findItems(QString::number(persisted.id_rule), Qt::MatchExactly).isEmpty());

        fixture.clearSentCommands();
        auto newRule = exampleRule();
        newRule.port_dest = 8443;
        answerRuleEditor([&](AddRuleForm &editor) { setRuleEditor(editor, newRule); });
        form->findChild<QPushButton *>("addRuleButton")->click();
        QTRY_VERIFY(!form->isOperationActive());
        const auto commands = fixture.sentCommands();
        QVERIFY(std::any_of(commands.cbegin(), commands.cend(), [](const auto &command) {
            return command.action == REPLACE_SAVED_RULES_COMMAND;
        }));
        QCOMPARE(fixture.savedRules.last().dest_port, 8443);
    }

    void rulesFormShowsWildcardsAndDeletesConfirmedDynamicRule() {
        NetlinkFixture fixture;
        SqliteRuleRow user = exampleRule();
        user.id_rule = 4;
        SqliteRuleRow automatic = exampleRule();
        automatic.id_rule = -13;
        automatic.in_out = 2;
        automatic.proto = 2;
        QList<rule_table::Row> users{projectedRule(user)};
        fixture.trackRules = true;
        QCOMPARE(fixture.manager().addAutomaticRule({{automatic.id_rule}, *parseRuleMatch(automatic)}),
                 policy::PublicationResult::Applied);
        AutomaticRules automaticRules(bindPolicyKernel(&fixture.manager()));
        QVERIFY(automaticRules.loadInitial());
        fixture.clearSentCommands();
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&fixture.manager()));
        RulesForm form(nullptr, users, operations, &automaticRules);
        auto *userTable = form.findChild<QTableWidget *>("savedRulesTable");
        auto *dynamicTable = form.findChild<QTableWidget *>("automaticRulesTable");
        QCOMPARE(userTable->rowCount(), 1);
        QCOMPARE(dynamicTable->rowCount(), 1);
        QVERIFY(userTable->isColumnHidden(0));
        QCOMPARE(rowText(*userTable, 0), (QStringList{"4", "Input", "192.0.2.12", "80",
                                                      "Any", "Any", "TCP", "Deny", "-", "-"}));
        QCOMPARE(rowText(*dynamicTable, 0), (QStringList{"13", "Output", "192.0.2.12", "80",
                                                        "Any", "Any", "UDP", "Deny", "-", "-"}));
        dynamicTable->setCurrentCell(0, 0);
        auto *remove = form.findChild<QPushButton *>("revokeRuleButton");
        answerMessageBox(QMessageBox::Cancel);
        remove->click();
        QTRY_VERIFY(!form.isOperationActive());
        QCOMPARE(dynamicTable->rowCount(), 1);
        QVERIFY(fixture.sentCommands().isEmpty());
        answerMessageBox();
        remove->click();
        QTRY_VERIFY(!form.isOperationActive());
        QCOMPARE(dynamicTable->rowCount(), 0);
        QVERIFY(automaticRules.installedRules().empty());
        QVERIFY(fixture.dynamicRules.isEmpty());
        QCOMPARE(fixture.sentCommands().size(), 1);
        QCOMPARE(fixture.sentCommands().first().action, DELETE_MATCHING_RULE_COMMAND);
        QCOMPARE(fixture.sentCommands().first().ruleId, -13);
    }

    void rulesFormPersistsAddEditAndDeleteAndSendsMatchingCommands() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter("ADS"));
        QVERIFY(copyDatabaseFixture());
        NetlinkFixture fixture;
        QList<rule_table::Row> users;
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&fixture.manager()));
        RulesForm form(nullptr, users, operations);
        auto *table = form.findChild<QTableWidget *>("savedRulesTable");
        QTimer::singleShot(0, [] {
            if (auto *editor = qobject_cast<AddRuleForm *>(QApplication::activeModalWidget())) {
                editor->findChild<QLineEdit *>("lineEditSrcAddr")->setText("192.0.2.12");
                editor->findChild<QCheckBox *>("checkBoxDstAAny")->click();
                editor->findChild<QCheckBox *>("checkBoxSrcPortAny")->click();
                editor->findChild<QSpinBox *>("spinBoxDstPort")->setValue(443);
                editor->findChild<QPushButton *>("pushButtonOk")->click();
            }
        });
        form.findChild<QPushButton *>("addRuleButton")->click();
        QTRY_VERIFY(!form.isOperationActive());
        QCOMPARE(users.size(), 1);
        const int createdId = users.first().id.value;
        QVERIFY(createdId > 0);
        QCOMPARE(table->rowCount(), 1);
        QCOMPARE(table->item(0, 5)->text(), QString("443"));
        QCOMPARE(fixture.sentCommands().size(), 1);
        QCOMPARE(fixture.sentCommands().first().action, REPLACE_SAVED_RULES_COMMAND);

        table->setCurrentCell(0, 5);
        QTimer::singleShot(0, [] {
            if (auto *editor = qobject_cast<AddRuleForm *>(QApplication::activeModalWidget())) {
                editor->findChild<QSpinBox *>("spinBoxDstPort")->setValue(8443);
                editor->findChild<QPushButton *>("pushButtonOk")->click();
            }
        });
        form.findChild<QPushButton *>("editRuleButton")->click();
        QTRY_VERIFY(!form.isOperationActive());
        QCOMPARE(table->item(0, 5)->text(), QString("8443"));
        QCOMPARE(fixture.sentCommands().size(), 2);
        QCOMPARE(fixture.sentCommands().at(1).action, REPLACE_SAVED_RULES_COMMAND);
        QCOMPARE(fixture.savedRules.first().dest_port, 8443);
        auto reloaded = readPolicyRows();
        QCOMPARE(reloaded.first().id_rule, createdId);
        QCOMPARE(reloaded.first().port_dest, 8443);

        table->setCurrentCell(0, 5);
        answerMessageBox();
        form.findChild<QPushButton *>("removeRuleButton")->click();
        QTRY_VERIFY(!form.isOperationActive());
        QCOMPARE(table->rowCount(), 0);
        QVERIFY(users.isEmpty());
        QCOMPARE(fixture.sentCommands().size(), 3);
        QCOMPARE(fixture.sentCommands().last().action, REPLACE_SAVED_RULES_COMMAND);
        QVERIFY(fixture.savedRules.isEmpty());
        reloaded = readPolicyRows();
        for (const SqliteRuleRow &rule : reloaded)
            QVERIFY(rule.id_rule != createdId);
    }

    void rulesFormKeepsProtocolLabelsAndWildcardsAcrossReloadAndEdit_data() {
        QTest::addColumn<unsigned>("protocol");
        QTest::addColumn<QString>("label");
        QTest::addColumn<bool>("wildcards");
        QTest::newRow("any") << 0u << QString("Any") << true;
        QTest::newRow("tcp") << 1u << QString("TCP") << false;
        QTest::newRow("udp") << 2u << QString("UDP") << true;
        QTest::newRow("icmp") << 3u << QString("ICMP") << false;
    }

    void rulesFormKeepsProtocolLabelsAndWildcardsAcrossReloadAndEdit() {
        QFETCH(unsigned, protocol);
        QFETCH(QString, label);
        QFETCH(bool, wildcards);
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter("ADS"));
        QVERIFY(copyDatabaseFixture());
        NetlinkFixture fixture;
        SqliteRuleRow input{0,
                            1,
                            "192.0.2.12",
                            "198.51.100.12",
                            protocol == 3 ? -1 : 80,
                            protocol == 3 ? -1 : 443,
                            protocol,
                            _DROP,
                            "-",
                            "-"};
        SqliteRuleRow output{0, 2, "-", "-", -1, -1, protocol, _ACCEPT, "-", "-"};
        const SqliteRuleRow initial = wildcards ? output : input;
        const SqliteRuleRow modified = wildcards ? input : output;
        const auto expected = [&](const SqliteRuleRow &rule, int id) {
            return QStringList{QString::number(id), rule.in_out == 1 ? "Input" : "Output",
                rule.ip_src == "-" ? "Any" : rule.ip_src,
                rule.port_src == -1 ? "Any" : QString::number(rule.port_src),
                rule.ip_dest == "-" ? "Any" : rule.ip_dest,
                rule.port_dest == -1 ? "Any" : QString::number(rule.port_dest),
                label, rule.action == _DROP ? "Deny" : "Accept", "-", "-"};
        };

        SqliteRuleRow automatic = initial;
        automatic.id_rule = -3;
        QList<rule_table::Row> users;
        fixture.trackRules = true;
        QCOMPARE(fixture.manager().addAutomaticRule({{automatic.id_rule}, *parseRuleMatch(automatic)}),
                 policy::PublicationResult::Applied);
        AutomaticRules automaticRules(bindPolicyKernel(&fixture.manager()));
        QVERIFY(automaticRules.loadInitial());
        fixture.clearSentCommands();
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&fixture.manager()));
        RulesForm first(nullptr, users, operations, &automaticRules);
        answerRuleEditor([&](AddRuleForm &editor) { setRuleEditor(editor, initial); });
        first.findChild<QPushButton *>("addRuleButton")->click();
        QTRY_VERIFY(!first.isOperationActive());
        QCOMPARE(users.size(), 1);
        const int storedId = users.first().id.value;
        auto *table = first.findChild<QTableWidget *>("savedRulesTable");
        QCOMPARE(rowText(*table, 0), expected(initial, storedId));
        QCOMPARE(rowText(*first.findChild<QTableWidget *>("automaticRulesTable"), 0), expected(initial, 3));

        RulesForm reloaded(nullptr, users, operations, &automaticRules);
        table = reloaded.findChild<QTableWidget *>("savedRulesTable");
        QCOMPARE(rowText(*table, 0), expected(initial, storedId));
        table->setCurrentCell(0, 5);
        answerRuleEditor([&](AddRuleForm &editor) { setRuleEditor(editor, modified); });
        reloaded.findChild<QPushButton *>("editRuleButton")->click();
        QTRY_VERIFY(!reloaded.isOperationActive());
        QCOMPARE(rowText(*table, 0), expected(modified, storedId));
        QCOMPARE(fixture.sentCommands().size(), 2);
    }

    void editingAnActivelySortedColumnKeepsFieldsWithTheirRuleId() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter("ADS"));
        QVERIFY(copyDatabaseFixture());
        SqliteRuleRow first = exampleRule(), second = first;
        second.ip_src = "192.0.2.80";
        second.port_dest = 100;
        QVERIFY(insertRule(first));
        QVERIFY(insertRule(second));
        NetlinkFixture link;
        QList<rule_table::Row> users{projectedRule(first), projectedRule(second)};
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&link.manager()));
        RulesForm form(nullptr, users, operations);
        auto *table = form.findChild<QTableWidget *>("savedRulesTable");
        table->sortItems(2, Qt::AscendingOrder);
        table->setCurrentCell(0, 2);
        SqliteRuleRow edited = first;
        edited.ip_src = "192.0.2.99";
        edited.port_dest = 443;
        answerRuleEditor([&](AddRuleForm &editor) { setRuleEditor(editor, edited); });
        form.findChild<QPushButton *>("editRuleButton")->click();
        QTRY_VERIFY(!form.isOperationActive());
        QCOMPARE(table->item(0, 0)->text().toInt(), second.id_rule);
        QCOMPARE(table->item(0, 5)->text().toInt(), 100);
        QCOMPARE(table->item(1, 0)->text().toInt(), first.id_rule);
        QCOMPARE(table->item(1, 5)->text().toInt(), 443);
    }

    void rulesFormCancelledActionsLeaveTheVisibleRuleAndKernelUnchanged() {
        NetlinkFixture fixture;
        SqliteRuleRow rule = exampleRule();
        rule.id_rule = 4;
        QList<rule_table::Row> users{projectedRule(rule)};
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&fixture.manager()));
        RulesForm form(nullptr, users, operations);
        auto *table = form.findChild<QTableWidget *>("savedRulesTable");
        const auto before = rowText(*table, 0);
        form.findChild<QPushButton *>("editRuleButton")->click();
        QTRY_VERIFY(!form.isOperationActive());
        form.findChild<QPushButton *>("removeRuleButton")->click();
        QTRY_VERIFY(!form.isOperationActive());
        form.findChild<QPushButton *>("revokeRuleButton")->click();

        const auto cancel = [](AddRuleForm &editor) {
            editor.findChild<QPushButton *>("pushButtonCancel")->click();
        };
        answerRuleEditor(cancel);
        form.findChild<QPushButton *>("addRuleButton")->click();
        QTRY_VERIFY(!form.isOperationActive());
        table->setCurrentCell(0, 5);
        answerRuleEditor(cancel);
        form.findChild<QPushButton *>("editRuleButton")->click();
        QTRY_VERIFY(!form.isOperationActive());
        answerMessageBox(QMessageBox::Cancel);
        form.findChild<QPushButton *>("removeRuleButton")->click();
        QTRY_VERIFY(!form.isOperationActive());
        QCOMPARE(table->rowCount(), 1);
        QCOMPARE(rowText(*table, 0), before);
        QVERIFY(fixture.sentCommands().isEmpty());
    }

    void editingToAnExistingRuleShowsADuplicateWarning() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter("ADS"));
        QVERIFY(copyDatabaseFixture());
        NetlinkFixture fixture;
        SqliteRuleRow first = exampleRule(), second = exampleRule();
        first.port_src = 8000;
        QVERIFY(insertRules({first, second}));
        QList<rule_table::Row> users{projectedRule(first), projectedRule(second)};
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&fixture.manager()));
        RulesForm form(nullptr, users, operations);
        auto *table = form.findChild<QTableWidget *>("savedRulesTable");
        const int row = table->findItems(QString::number(first.id_rule), Qt::MatchExactly).first()->row();
        const auto before = rowText(*table, row);
        table->setCurrentCell(row, 5);

        int phase = 0;
        QString warning;
        QTimer response;
        connect(&response, &QTimer::timeout, [&] {
            auto *modal = QApplication::activeModalWidget();
            if (auto *box = qobject_cast<QMessageBox *>(modal)) {
                warning = box->text();
                box->accept();
            } else if (auto *editor = qobject_cast<AddRuleForm *>(modal)) {
                if (phase++ == 0) {
                    setRuleEditor(*editor, second);
                } else {
                    response.stop();
                    editor->findChild<QPushButton *>("pushButtonCancel")->click();
                }
            }
        });
        response.start(0);
        form.findChild<QPushButton *>("editRuleButton")->click();
        QTRY_VERIFY(!form.isOperationActive());
        QCOMPARE(warning, QString("The rule already exists!"));
        QCOMPARE(rowText(*table, row), before);
        QVERIFY(fixture.sentCommands().isEmpty());
    }
};

QTEST_MAIN(AdsPolicyTest)
#include "test_ads_policy.moc"
