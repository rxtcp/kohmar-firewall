#include "Common/capture_detection.h"
#include "Runtime/compose.h"
#include "ADS/addruleform.h"
#include "ADS/ads_settings_dialog.h"
#include "ADS/alert_table.h"
#include "ADS/anomaly_frame.h"
#include "Detection/application/detector_training.h"
#include "ADS/learning_flow_dialog.h"
#include "ADS/learning_tcp_dialog.h"
#include "ADS/rulesform.h"
#include "ADS/mainwindow.h"
#include "Common/dbmanager.h"
#include "Common/policy_backend.h"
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
#include <QTableWidget>
#include <QSlider>
#include <QTimer>
#include <csignal>
#include <linux/genetlink.h>
#include <sys/resource.h>

#include "ads_widget_fixture.h"

using namespace ads_test;

class AdsPolicyTest : public QObject {
    Q_OBJECT

private slots:
    void rejectedManualRuleDoesNotEnterTheDatabaseOrGrid() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter("ADS"));
        QVERIFY(copyDatabaseFixture());
        NetlinkFixture link;
        link.acknowledgement = false;
        QList<Rule *> users;
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&link.manager()));
        RulesForm form(nullptr, &users, operations);
        QPointer<AddRuleForm> dialog;
        answerRuleEditor([&](AddRuleForm &editor) {
            dialog = &editor;
            setRuleEditor(editor, exampleRule());
        });
        form.findChild<QPushButton *>("pushButton")->click();
        QTRY_VERIFY(!form.isOperationActive());
        QVERIFY(dialog.isNull());
        QCOMPARE(users.size(), 0);
        QCOMPARE(form.findChild<QTableWidget *>("tableWidget")->rowCount(), 0);
        std::unique_ptr<QList<Rule *>> saved(DbManager::getRulesFromDb());
        for (auto *rule : *saved) QVERIFY(rule->ip_src != exampleRule().ip_src);
        qDeleteAll(*saved);
    }

    void rejectedSnapshotKeepsEveryAddressOfTheDnsRuleOutOfBothStores() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter("ADS"));
        QVERIFY(copyDatabaseFixture());
        NetlinkFixture link;
        link.refuseRequest = 1;
        QList<Rule *> users;
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&link.manager()));
        RulesForm form(nullptr, &users, operations);
        Rule rule = exampleRule();
        rule.ip_src = "source.test";
        answerRuleEditor([&](AddRuleForm &editor) { setRuleEditor(editor, rule); });
        form.findChild<QPushButton *>("pushButton")->click();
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
        PacksReceiver receiver;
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

    void lostAcknowledgementRetriesTheSameRuleId() {
        NetlinkFixture link;
        Rule r = exampleRule();
        r.id_rule = 32;
        link.lostReplies = 1;
        QVERIFY(link.manager().sendRuleToKernel(&r));
        QCOMPARE(link.sentCommands().size(), 2);
        for (const auto &command : link.sentCommands()) QCOMPARE(command.ruleId, r.id_rule);
    }

    void pauseReadsInitialAndUnacknowledgedKernelStateAndReportsInactiveHooks() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        NetlinkFixture link;
        link.firewall.enabled = 0;
        PacksReceiver receiver;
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
        Rule allow = exampleRule();
        allow.ip_src = "-";
        allow.port_src = -1;
        allow.action = _ACCEPT;
        QVERIFY(DbManager::addToDb(&allow));
        NetlinkFixture link;
        link.dynamicRules.append({-2, 1, 0xc0000201, 80, 0, -1, 1, _DROP, ADS_RULE_ANY_DESTINATION});
        link.packetsMatched[allow.id_rule] = 18;
        PacksReceiver receiver;
        const auto runtime = bindAdsApplication(receiver, &link.manager());
        auto &application = *runtime;
        MainWindow window(nullptr, application);
        window.findChild<QAction *>("rules")->trigger();
        auto *form = window.findChild<RulesForm *>();
        auto *saved = form->findChild<QTableWidget *>("tableWidget");
        auto *dynamic = form->findChild<QTableWidget *>("tableWidget_2");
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
        PacksReceiver receiver;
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
        PacksReceiver receiver;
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
        QList<Rule *> users;
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&link.manager()));
        RulesForm form(nullptr, &users, operations);
        auto *table = form.findChild<QTableWidget *>("tableWidget");
        auto expected = exampleRule();
        link.lostReplies = 2;
        answerRuleEditor([&](AddRuleForm &editor) { setRuleEditor(editor, expected); });
        form.findChild<QPushButton *>("pushButton")->click();
        QTRY_VERIFY(!form.isOperationActive());
        QCOMPARE(table->rowCount(), 1);
        const int id = table->item(0, 0)->text().toInt();
        QVERIFY(id > 0);
        QCOMPARE(link.savedRules.size(), 1);
        QCOMPARE(link.savedRules.first().id_rule, id);
        QCOMPARE(link.sentCommands().last().action, GET_SAVED_RULES_COMMAND);

        table->setCurrentCell(0, 1);
        expected.port_dest = 443;
        link.lostReplies = 2;
        answerRuleEditor([&](AddRuleForm &editor) { setRuleEditor(editor, expected); });
        form.findChild<QPushButton *>("pushButton_2")->click();
        QTRY_VERIFY(!form.isOperationActive());
        QCOMPARE(table->item(0, 0)->text().toInt(), id);
        QCOMPARE(table->item(0, 5)->text(), QString("443"));
        QCOMPARE(link.savedRules.first().dest_port, 443);
        QCOMPARE(link.sentCommands().last().action, GET_SAVED_RULES_COMMAND);
        std::unique_ptr<QList<Rule *>> edited(DbManager::getRulesFromDb());
        const auto row = std::find_if(edited->cbegin(), edited->cend(), [id](const Rule *r) { return r->id_rule == id; });
        const int savedPort = row == edited->cend() ? -1 : (*row)->port_dest;
        qDeleteAll(*edited);
        QCOMPARE(savedPort, 443);

        table->setCurrentCell(0, 1);
        link.lostReplies = 2;
        answerMessageBox();
        form.findChild<QPushButton *>("pushButton_3")->click();
        QTRY_VERIFY(!form.isOperationActive());
        QCOMPARE(table->rowCount(), 0);
        QVERIFY(users.isEmpty());
        QVERIFY(link.savedRules.isEmpty());
        QCOMPARE(link.sentCommands().last().action, GET_SAVED_RULES_COMMAND);
        std::unique_ptr<QList<Rule *>> after(DbManager::getRulesFromDb());
        const bool persisted = std::any_of(after->cbegin(), after->cend(), [id](const Rule *r) { return r->id_rule == id; });
        qDeleteAll(*after);
        QVERIFY(!persisted);
    }

    void staleSnapshotAfterLostRepliesLeavesDesiredPolicyPending() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter("ADS"));
        QVERIFY(copyDatabaseFixture());
        NetlinkFixture link;
        link.trackRules = true;
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&link.manager()));
        Rule input = exampleRule();
        input.ip_dest = "0.0.0.0";
        const auto created = operations.add({*ruleCriteria(input)});
        QVERIFY(created.persisted);
        Rule updated = presentRule(created.rows.first());
        updated.ip_dest = "-";
        link.discardReplacement = true;
        link.lostReplies = 2;
        const auto edited = operations.edit({{updated.id_rule}, *ruleCriteria(updated)});
        QVERIFY(edited.persisted);
        QCOMPARE(edited.status, PolicyOperations::Status::Pending);
        QCOMPARE(link.sentCommands().last().action, GET_SAVED_RULES_COMMAND);
        QCOMPARE(link.savedRules.first().dest_ip, 0u);
        QCOMPARE(link.savedRules.first().address_flags & ADS_RULE_ANY_DESTINATION, 0u);

        std::unique_ptr<QList<Rule *>> loaded(DbManager::getRulesFromDb());
        QString destination;
        for (const Rule *r : *loaded)
            if (r->id_rule == updated.id_rule)
                destination = r->ip_dest;
        qDeleteAll(*loaded);
        QCOMPARE(destination, QString("-"));
        link.discardReplacement = false;
        QCOMPARE(operations.synchronize(false).status, PolicyOperations::Status::Applied);
        QCOMPARE(link.savedRules.first().address_flags & ADS_RULE_ANY_DESTINATION, ADS_RULE_ANY_DESTINATION);
    }

    void missingAcknowledgementsAndReadbackKeepAnAppliedChangeInSqlite() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        NetlinkFixture link;
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&link.manager()));
        link.lostReplies = 2;
        link.savedListUnreachable = true;
        const auto created = operations.add({*ruleCriteria(exampleRule())});
        QVERIFY(created.persisted);
        QCOMPARE(created.status, PolicyOperations::Status::Pending);
        const auto rule = presentRule(created.rows.first());
        QCOMPARE(link.savedRules.first().id_rule, rule.id_rule);
        std::unique_ptr<QList<Rule *>> loaded(DbManager::getRulesFromDb());
        QCOMPARE(loaded->size(), 1);
        QCOMPARE(loaded->first()->id_rule, rule.id_rule);
        qDeleteAll(*loaded);

        link.lostReplies = 2;
        const auto removed = operations.remove(policy::RuleId{rule.id_rule});
        QVERIFY(removed.persisted);
        QCOMPARE(removed.status, PolicyOperations::Status::Pending);
        QVERIFY(link.savedRules.isEmpty());
        loaded.reset(DbManager::getRulesFromDb());
        QVERIFY(loaded->isEmpty());
    }

    void lostReplacementRepliesRequireAReadyPolicyOwnedByThisSocket_data() {
        QTest::addColumn<bool>("ready");
        QTest::addColumn<unsigned>("owner");
        QTest::addColumn<bool>("applied");
        QTest::newRow("not-ready") << false << 431u << false;
        QTest::newRow("owned-by-a-different-client") << true << 1092u << false;
        QTest::newRow("no-owner") << true << 0u << false;
        QTest::newRow("ours") << true << 431u << true;
    }

    void lostReplacementRepliesRequireAReadyPolicyOwnedByThisSocket() {
        QFETCH(bool, ready);
        QFETCH(unsigned, owner);
        QFETCH(bool, applied);
        NetlinkFixture fixture;
        fixture.firewall.policy_ready = ready;
        fixture.firewall.owner_port = owner;
        fixture.discardReplacement = true;
        fixture.lostReplies = 2;
        using Status = NetLinkManager::PolicyResult;
        QCOMPARE(fixture.manager().replaceSavedRules({}), applied ? Status::Applied : Status::Pending);
    }

    void kernelReceivesTheSnapshotOnlyAfterTheDesiredPolicyIsDurable() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        NetlinkFixture link;
        bool durable = false;
        link.observeReplacement = [&] {
            QList<Rule> saved;
            durable = DbManager::loadBootPolicy("db_firewall.sqlite", saved) && saved.size() == 1;
        };
        const PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&link.manager()));
        QVERIFY(operations.add({*ruleCriteria(exampleRule())}).persisted);
        QVERIFY(durable);
    }

    void rejectedPolicyDoesNotRollBackAConcurrentExternalSqliteEdit() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        Rule edited = exampleRule(), unrelated = edited;
        unrelated.port_dest = 443;
        QVERIFY(DbManager::addRules({&edited, &unrelated}));
        NetlinkFixture link;
        bool externalEdit = false;
        link.acknowledgement = false;
        link.observeReplacement = [&] {
            externalEdit = executeSql("db_firewall.sqlite", {
                QString("UPDATE rule SET port_dest=8443 WHERE id_rule=%1").arg(unrelated.id_rule),
            });
        };
        edited.port_dest = 8080;
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&link.manager()));
        const auto result = operations.edit({{edited.id_rule}, *ruleCriteria(edited)});
        QCOMPARE(result.status, PolicyOperations::Status::Pending);
        QVERIFY(!result.persisted);
        QVERIFY(externalEdit);
        QList<Rule> stored;
        QVERIFY(DbManager::loadBootPolicy("db_firewall.sqlite", stored));
        QCOMPARE(stored.size(), 2);
        QCOMPARE(stored.first().id_rule, unrelated.id_rule);
        QCOMPARE(stored.first().port_dest, 8443);
        QCOMPARE(stored.last().id_rule, edited.id_rule);
        QCOMPARE(stored.last().port_dest, 8080);
        QVERIFY(link.savedRules.isEmpty());
    }

    void startupAndRefreshHoldThePolicyLockUntilKernelPublication() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        Rule original = exampleRule();
        QVERIFY(DbManager::addToDb(&original));
        NetlinkFixture link;
        int blockedWrites = 0;
        link.observeReplacement = [&] {
            Rule concurrent = original;
            concurrent.port_dest = 443;
            if (!DbManager::addToDb(&concurrent))
                ++blockedWrites;
        };
        PacksReceiver receiver;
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
        QList<Rule *> users;
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&link.manager()));
        RulesForm form(nullptr, &users, operations);
        answerRuleEditor([&](AddRuleForm &editor) { setRuleEditor(editor, exampleRule()); });
        form.findChild<QPushButton *>("pushButton")->click();
        const bool sent = link.awaitingReply.tryAcquire(1, 2000);
        const bool stillWorking = form.isOperationActive();
        auto *tabs = form.findChild<QTabWidget *>("tabWidget");
        tabs->setCurrentIndex(1);
        link.continueReply.release();
        QVERIFY(sent);
        QVERIFY(stillWorking);
        QCOMPARE(tabs->currentIndex(), 1);
        QTRY_VERIFY(!form.isOperationActive());
        QCOMPARE(users.size(), 1);
        qDeleteAll(users);
    }

    void failedEditAndDeleteKeepConfirmedRuleInBothStores() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter("ADS"));
        QVERIFY(copyDatabaseFixture());
        Rule saved = exampleRule();
        DbManager::addToDb(&saved);
        QList<Rule *> users{&saved};
        NetlinkFixture link;
        link.acknowledgement = false;
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&link.manager()));
        RulesForm form(nullptr, &users, operations);
        auto *table = form.findChild<QTableWidget *>("tableWidget");
        table->setCurrentCell(0, 1);
        const auto row = rowText(*table, 0);
        auto edited = saved;
        edited.port_dest = 443;
        answerRuleEditor([&](AddRuleForm &editor) { setRuleEditor(editor, edited); });
        form.findChild<QPushButton *>("pushButton_2")->click();
        QTRY_VERIFY(!form.isOperationActive());
        QCOMPARE(rowText(*table, 0), row);
        answerMessageBox();
        form.findChild<QPushButton *>("pushButton_3")->click();
        QTRY_VERIFY(!form.isOperationActive());
        QCOMPARE(users.size(), 1);
        QCOMPARE(rowText(*table, 0), row);
        std::unique_ptr<QList<Rule *>> stored(DbManager::getRulesFromDb());
        QCOMPARE(stored->first()->id_rule, saved.id_rule);
        QCOMPARE(stored->first()->port_dest, -1);
        qDeleteAll(*stored);
    }

    void restoredAllowAndDenyAreSentInCreationOrder() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter("ADS"));
        QVERIFY(copyDatabaseFixture());
        QVERIFY(writeReceiverFiles(receiverSettings));
        Rule deny = exampleRule(), allow = deny;
        allow.action = _ACCEPT;
        DbManager::addToDb(&deny);
        DbManager::addToDb(&allow);
        NetlinkFixture link;
        PacksReceiver receiver;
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
        QList<Rule *> rules;
        AddRuleForm form(nullptr, &rules);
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
        QCOMPARE(rules.size(), 1);
        std::unique_ptr<Rule> rule(rules.first());
        QCOMPARE(rule->in_out, 2u);
        QCOMPARE(rule->ip_src, QString("192.0.2.12"));
        QCOMPARE(rule->ip_dest, QString("-"));
        QCOMPARE(rule->port_src, -1);
        QCOMPARE(rule->port_dest, 443);
        QCOMPARE(rule->proto, 1u);
        QCOMPARE(rule->action, 1u);
        QCOMPARE(rule->host_name_src, QString("-"));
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
        QList<Rule *> rules;
        AddRuleForm form(nullptr, &rules);
        form.findChild<QLineEdit *>("lineEditSrcAddr")->setText(source);
        form.findChild<QLineEdit *>("lineEditDstAddr")->setText(destination);
        form.findChild<QPushButton *>("pushButtonOk")->click();
        QTRY_COMPARE(form.result(), int(QDialog::Accepted));

        QStringList actual;
        for (const Rule *rule : rules) {
            QCOMPARE(rule->host_name_src, source.endsWith(".test") ? source : QString("-"));
            QCOMPARE(rule->host_name_dest, destination.endsWith(".test") ? destination : QString("-"));
            actual << rule->ip_src + " / " + rule->ip_dest;
        }
        qDeleteAll(rules);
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
        QList<Rule *> rules;
        AddRuleForm form(nullptr, &rules);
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
        QVERIFY(rules.isEmpty());
        QVERIFY(!form.okay_flag);
        QCOMPARE(message, expectedMessage);
    }

    void editingRejectsNonNumericAddressAndCancelRetainsRule() {
        Rule rule = exampleRule();
        QList<Rule *> rules;
        AddRuleForm form(nullptr, &rules, &rule);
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
        QCOMPARE(rule.ip_src, QString("192.0.2.12"));
        QVERIFY(rules.isEmpty());
    }

    void editingUpdatesRuleInPlaceAndPreservesId() {
        Rule rule = exampleRule();
        rule.id_rule = 7;
        QList<Rule *> rules{&rule};
        AddRuleForm form(nullptr, &rules, &rule);
        auto *wildcard = form.findChild<QCheckBox *>("checkBoxDstAAny");
        wildcard->click();
        auto *destination = form.findChild<QLineEdit *>("lineEditDstAddr");
        QVERIFY(destination->isEnabled());
        destination->setText("198.51.100.7");
        form.findChild<QPushButton *>("pushButtonOk")->click();
        QCOMPARE(form.result(), int(QDialog::Accepted));
        QCOMPARE(rules.size(), 1);
        QCOMPARE(rules.first(), &rule);
        QCOMPARE(rule.id_rule, 7);
        QCOMPARE(rule.ip_dest, QString("198.51.100.7"));
    }

    void databaseRoundTripsRulesInDescendingIdOrder() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter("ADS"));
        QVERIFY(copyDatabaseFixture());
        std::unique_ptr<QList<Rule *>> shipped(DbManager::getRulesFromDb());
        QVERIFY(shipped->isEmpty());
        qDeleteAll(*shipped);

        Rule first = exampleRule();
        Rule second = exampleRule();
        second.ip_src = "198.51.100.44";
        second.host_name_src = "192.0.2.90";
        DbManager::addToDb(&first);
        DbManager::addToDb(&second);
        QVERIFY(first.id_rule > 0);
        QVERIFY(second.id_rule > first.id_rule);

        first.proto = 2;
        first.port_src = 53;
        first.in_out = 2;
        first.action = _ACCEPT;
        DbManager::updateInDb(&first);
        std::unique_ptr<QList<Rule *>> result(DbManager::getRulesFromDb());
        QVERIFY(result->size() >= 2);
        QVERIFY(result->at(0)->id_rule > second.id_rule);
        QCOMPARE(result->at(0)->priority, second.priority);
        QCOMPARE(result->at(0)->ip_src, QString("192.0.2.90"));
        QCOMPARE(result->at(1)->id_rule, first.id_rule);
        QCOMPARE(result->at(1)->ip_src, first.ip_src);
        QCOMPARE(result->at(1)->ip_dest, QString("-"));
        QCOMPARE(result->at(1)->in_out, 2u);
        QCOMPARE(result->at(1)->port_src, 53);
        QCOMPARE(result->at(1)->port_dest, -1);
        QCOMPARE(result->at(1)->proto, 2u);
        QCOMPARE(result->at(1)->action, unsigned(_ACCEPT));
        const int resolvedId = result->at(0)->id_rule;
        qDeleteAll(*result);

        QVERIFY(DbManager::removeFromDb(resolvedId));
        result.reset(DbManager::getRulesFromDb());
        QCOMPARE(result->first()->id_rule, first.id_rule);
        qDeleteAll(*result);
    }

    void localDatabaseTakesPrecedenceAndDeletedRuleIdsAreNeverReused() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter("ADS"));
        QVERIFY(copyDatabaseFixture());
        QVERIFY(QFile::copy("../Common/db_firewall.sqlite", "db_firewall.sqlite"));
        Rule first = exampleRule();
        QVERIFY(DbManager::addToDb(&first));
        QList<Rule> local, legacy;
        QVERIFY(DbManager::loadBootPolicy("db_firewall.sqlite", local));
        QVERIFY(DbManager::loadBootPolicy("../Common/db_firewall.sqlite", legacy));
        QCOMPARE(local.size(), 1);
        QVERIFY(legacy.isEmpty());
        QVERIFY(DbManager::removeFromDb(first.id_rule));
        Rule second = exampleRule();
        QVERIFY(DbManager::addToDb(&second));
        QVERIFY(second.id_rule > first.id_rule);
        QVERIFY(!DbManager::removeFromDb(first.id_rule));
    }

    void overlappingAddressListsKeepIndependentDnsSelectors() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QList<Rule *> users;
        NetlinkFixture link;
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&link.manager()));
        RulesForm form(nullptr, &users, operations);
        for (const QString &source : {QStringLiteral("192.0.2.90"), QStringLiteral("source.test"),
                                      QStringLiteral("alias.test")}) {
            Rule rule = exampleRule();
            rule.ip_src = source;
            answerRuleEditor([&](AddRuleForm &editor) { setRuleEditor(editor, rule); });
            form.findChild<QPushButton *>("pushButton")->click();
            QTRY_VERIFY(!form.isOperationActive());
        }
        QCOMPARE(users.size(), 5);
        QCOMPARE(link.savedRules.size(), 5);
        QCOMPARE(std::count_if(users.cbegin(), users.cend(), [](const Rule *r) {
            return r->ip_src == "192.0.2.90";
        }), 3);
        qDeleteAll(users);
    }

    void databaseExpandsHostsAndFallsBackToStoredAddresses_data() {
        const QString source = "source.test", destination = "destination.test";
        const QString unresolved = "temporary.test", unset = "-";
        const QStringList both{"192.0.2.90 / 198.51.100.90", "192.0.2.90 / 198.51.100.91",
                               "192.0.2.91 / 198.51.100.90", "192.0.2.91 / 198.51.100.91"};
        const QStringList onlySource{"192.0.2.90 / 198.51.100.10", "192.0.2.91 / 198.51.100.10"};
        const QStringList onlyDestination{"192.0.2.10 / 198.51.100.90", "192.0.2.10 / 198.51.100.91"};
        const QStringList stored{"192.0.2.10 / 198.51.100.10"};

        QTest::addColumn<QString>("sourceName");
        QTest::addColumn<QString>("destinationName");
        QTest::addColumn<QStringList>("expected");
        QTest::newRow("both-resolve") << source << destination << both;
        QTest::newRow("source-unresolved") << unresolved << destination << onlyDestination;
        QTest::newRow("destination-unresolved") << source << unresolved << onlySource;
        QTest::newRow("both-unresolved") << unresolved << unresolved << stored;
        QTest::newRow("source-only-resolves") << source << unset << onlySource;
        QTest::newRow("source-only-unresolved") << unresolved << unset << stored;
        QTest::newRow("destination-only-resolves") << unset << destination << onlyDestination;
        QTest::newRow("destination-only-unresolved") << unset << unresolved << stored;
    }

    void databaseExpandsHostsAndFallsBackToStoredAddresses() {
        QFETCH(QString, sourceName);
        QFETCH(QString, destinationName);
        QFETCH(QStringList, expected);
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter("ADS"));
        QVERIFY(copyDatabaseFixture());

        Rule saved = exampleRule();
        saved.ip_src = "192.0.2.10";
        saved.ip_dest = "198.51.100.10";
        saved.host_name_src = sourceName;
        saved.host_name_dest = destinationName;
        DbManager::addToDb(&saved);
        QVERIFY(saved.id_rule > 0);

        QMap<QString, int> endpoints;
        std::unique_ptr<QList<Rule *>> reloaded(DbManager::getRulesFromDb());
        for (const Rule *rule : *reloaded) {
            if (rule->host_name_src != sourceName || rule->host_name_dest != destinationName)
                continue;
            QCOMPARE(rule->host_name_src, sourceName);
            QCOMPARE(rule->host_name_dest, destinationName);
            QCOMPARE(rule->proto, saved.proto);
            QCOMPARE(rule->action, saved.action);
            QCOMPARE(rule->priority, saved.priority);
            endpoints.insert(rule->ip_src + " / " + rule->ip_dest, rule->id_rule);
        }
        qDeleteAll(*reloaded);
        QCOMPARE(endpoints.keys(), expected);
        QSet<int> ids;
        for (auto id : endpoints) ids.insert(id);
        QCOMPARE(ids.size(), expected.size());
        const auto originalEndpoint = saved.ip_src + " / " + saved.ip_dest;
        QCOMPARE(ids.contains(saved.id_rule), endpoints.contains(originalEndpoint));
        reloaded.reset(DbManager::getRulesFromDb());
        for (auto *r : *reloaded)
            if (r->host_name_src == sourceName && r->host_name_dest == destinationName)
                QCOMPARE(endpoints.value(r->ip_src + " / " + r->ip_dest), r->id_rule);
        qDeleteAll(*reloaded);
    }

    void dnsRefreshKeepsSurvivingIdsAndRemovesRetiredRulesFromKernel() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter("ADS"));
        QVERIFY(copyDatabaseFixture());
        QVERIFY(writeReceiverFiles(receiverSettings));
        Rule r = exampleRule();
        r.host_name_src = "rotating.test";
        rotatingAddresses = {QHostAddress("192.0.2.10"), QHostAddress("192.0.2.11"), QHostAddress("192.0.2.12")};
        QVERIFY(DbManager::addToDb(&r));
        std::unique_ptr<QList<Rule *>> previous(DbManager::getRulesFromDb());
        QMap<QString, int> ids;
        for (auto *rr : *previous) {
            if (rr->host_name_src == r.host_name_src) {
                ids.insert(rr->ip_src, rr->id_rule);
                QVERIFY(DbManager::updateInDb(rr)); // Accepting an unchanged editor keeps DNS tracking.
                QCOMPARE(rr->host_name_src, r.host_name_src);
            }
        }
        qDeleteAll(*previous);
        QCOMPARE(ids.size(), 3);
        // An explicitly removed address stays removed even while DNS still returns it.
        QVERIFY(DbManager::removeFromDb(ids["192.0.2.12"]));
        rotatingAddresses.removeFirst();
        NetlinkFixture link;
        link.savedRules.append({ids["192.0.2.10"], 1, 0, -1, 0, -1, 1, _DROP});
        PacksReceiver receiver;
        const auto runtime = bindAdsApplication(receiver, &link.manager());
        auto &application = *runtime;
        MainWindow window(nullptr, application);
        QCOMPARE(link.savedRules.size(), 1);
        QCOMPARE(link.savedRules.first().id_rule, ids["192.0.2.11"]);
    }

    void dnsRuleRecoversAfterARefreshWithOnlyExcludedAddresses() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter("ADS"));
        QVERIFY(copyDatabaseFixture());
        Rule first = exampleRule(), second = first;
        first.host_name_src = second.host_name_src = "rotating.test";
        first.ip_src = "192.0.2.10";
        second.ip_src = "192.0.2.11";
        rotatingAddresses = {QHostAddress(first.ip_src), QHostAddress(second.ip_src)};
        QVERIFY(DbManager::addRules({&first, &second}));
        QVERIFY(DbManager::removeFromDb(first.id_rule));
        const auto dnsSources = [&] {
            std::unique_ptr<QList<Rule *>> rows(DbManager::getRulesFromDb());
            QStringList result;
            for (const auto *row : *rows)
                if (row->host_name_src == first.host_name_src)
                    result.append(row->ip_src);
            qDeleteAll(*rows);
            return result;
        };
        rotatingAddresses = {QHostAddress(first.ip_src)};
        QVERIFY(dnsSources().isEmpty());
        rotatingAddresses.clear();
        QVERIFY(dnsSources().isEmpty());
        rotatingAddresses = {QHostAddress(first.ip_src), QHostAddress("192.0.2.40")};
        QCOMPARE(dnsSources(), QStringList{"192.0.2.40"});
    }

    void editingAResolvedPairPinsTheNewAddressAndExcludesTheOldOne() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        NetlinkFixture link;
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&link.manager()));
        Rule named = exampleRule();
        named.host_name_src = "rotating.test";
        rotatingAddresses = {QHostAddress(named.ip_src), QHostAddress("192.0.2.14")};
        const auto created = operations.add({*ruleCriteria(named)});
        QCOMPARE(created.status, PolicyOperations::Status::Applied);
        auto edit = presentRule(created.rows.first());
        edit.ip_src = "192.0.2.20";
        const auto edited = operations.edit({{edit.id_rule}, *ruleCriteria(edit)});
        QCOMPARE(edited.status, PolicyOperations::Status::Applied);
        QCOMPARE(edited.rows.first().sourceName, QString("-"));

        QCOMPARE(operations.synchronize(true).status, PolicyOperations::Status::Applied);
        QCOMPARE(link.savedRules.size(), 2);
        QCOMPARE(link.savedRules.first().id_rule, edit.id_rule);
        QCOMPARE(link.savedRules.first().src_ip, QHostAddress(edit.ip_src).toIPv4Address());
        QCOMPARE(link.savedRules.last().src_ip, QHostAddress("192.0.2.14").toIPv4Address());
    }

    void excludingTheLastAddressKeepsTheDnsSelectorAndItsPriority() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        Rule saved = exampleRule();
        saved.host_name_src = "rotating.test";
        rotatingAddresses = {QHostAddress(saved.ip_src)};
        QVERIFY(DbManager::addToDb(&saved));
        QVERIFY(DbManager::removeFromDb(saved.id_rule));
        bool ok = false;
        auto read = [&](bool inactive) {
            std::unique_ptr<QList<Rule *>> rows(DbManager::getRulesFromDb(&ok, true, inactive));
            QList<Rule> result;
            for (const auto *row : *rows)
                result.append(*row);
            qDeleteAll(*rows);
            return result;
        };
        const auto inactive = read(true);
        QVERIFY(ok);
        QCOMPARE(inactive.size(), 1);
        QCOMPARE(inactive.first().id_rule, 0);
        QCOMPARE(inactive.first().priority, saved.priority);

        rotatingAddresses.append(QHostAddress("192.0.2.40"));
        const auto active = read(false);
        QVERIFY(ok);
        QCOMPARE(active.size(), 1);
        QCOMPARE(active.first().ip_src, QString("192.0.2.40"));
        QCOMPARE(active.first().priority, saved.priority);
        QVERIFY(active.first().id_rule > saved.id_rule);
    }

    void temporaryDnsFailureKeepsTheCachedSourceWhenTheDestinationRecovers() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        Rule saved = exampleRule();
        saved.host_name_src = "rotating.test";
        saved.host_name_dest = "second.test";
        saved.ip_dest = "198.51.100.11";
        rotatingAddresses = {QHostAddress(saved.ip_src)};
        secondHostAddresses = {QHostAddress(saved.ip_dest)};
        QVERIFY(DbManager::addToDb(&saved));
        bool ok = false;
        auto read = [&] {
            std::unique_ptr<QList<Rule *>> rows(DbManager::getRulesFromDb(&ok));
            QList<Rule> result;
            for (const auto *row : *rows)
                result.append(*row);
            qDeleteAll(*rows);
            return result;
        };
        QCOMPARE(read().size(), 1);
        QVERIFY(ok);
        secondHostAddresses.clear();
        QVERIFY(read().isEmpty());
        QVERIFY(ok);
        secondHostAddresses = {QHostAddress("198.51.100.12")};
        temporaryDnsFailure = true;
        const auto restored = read();
        temporaryDnsFailure = false;
        QVERIFY(ok);
        QCOMPARE(restored.size(), 1);
        QCOMPARE(restored.first().ip_src, saved.ip_src);
        QCOMPARE(restored.first().ip_dest, QString("198.51.100.12"));
        QVERIFY(restored.first().id_rule > saved.id_rule);
    }

    void bootPolicyResolvesSelectorsFromTheCurrentDnsAnswerWithoutUpdatingSqlite() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        Rule named = exampleRule();
        named.host_name_src = "rotating.test";
        rotatingAddresses = {QHostAddress(named.ip_src)};
        QVERIFY(DbManager::addToDb(&named));
        const auto before = readFile("db_firewall.sqlite");
        rotatingAddresses = {QHostAddress("192.0.2.21")};
        QList<Rule> loaded;
        QVERIFY(DbManager::loadBootPolicy("db_firewall.sqlite", loaded, true));
        QCOMPARE(loaded.size(), 1);
        QCOMPARE(loaded.first().ip_src, QString("192.0.2.21"));
        QCOMPARE(loaded.first().priority, named.priority);
        QVERIFY(loaded.first().id_rule > named.id_rule);
        QCOMPARE(readFile("db_firewall.sqlite"), before);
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
        PacksReceiver receiver;
        const auto runtime = bindAdsApplication(receiver, &link.manager());
        auto &application = *runtime;
        MainWindow window(nullptr, application);
        QCOMPARE(link.savedRules.size(), 1);
        QCOMPARE(link.savedRules.first().id_rule, 7);
        QCOMPARE(readFile("db_firewall.sqlite"), before);
    }

    void historicCaseVariantsShareTheDnsSelectorWithoutLosingExclusions() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        Rule saved = exampleRule();
        saved.host_name_src = "rotating.test";
        QVERIFY(DbManager::addToDb(&saved));
        QVERIFY(DbManager::removeFromDb(saved.id_rule));
        QVERIFY(executeSql("db_firewall.sqlite", {
            "UPDATE dns_group SET group_key=replace(group_key,'rotating.test','ROTATING.TEST')",
            "UPDATE dns_exclusion SET group_key=replace(group_key,'rotating.test','ROTATING.TEST')"
        }));
        rotatingAddresses = {QHostAddress(saved.ip_src), QHostAddress("192.0.2.35")};
        bool ok = false;
        std::unique_ptr<QList<Rule *>> rows(DbManager::getRulesFromDb(&ok));
        QVERIFY(ok);
        QCOMPARE(rows->size(), 1);
        QCOMPARE(rows->first()->ip_src, QString("192.0.2.35"));
        QCOMPARE(rows->first()->priority, saved.priority);
        qDeleteAll(*rows);
    }

    void oversizedDnsExpansionPreservesTheLastValidGroupAndUnrelatedRules() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        Rule named = exampleRule(), literal = named;
        named.host_name_src = "rotating.test";
        literal.port_dest = 443;
        QVERIFY(DbManager::addRules({&named, &literal}));
        rotatingAddresses.clear();
        for (quint32 i = 0; i <= ADS_MAX_SAVED_RULES; ++i)
            rotatingAddresses.append(QHostAddress(0xc6120000u + i));
        bool ok = false;
        std::unique_ptr<QList<Rule *>> rows(DbManager::getRulesFromDb(&ok));
        QList<int> ids;
        for (const auto *rule : *rows)
            ids.append(rule->id_rule);
        qDeleteAll(*rows);
        QVERIFY(ok);
        QCOMPARE(ids, (QList<int>{literal.id_rule, named.id_rule}));
    }

    void savedPolicyRestoresEvenWhenReadingAutomaticRulesFails() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        Rule saved = exampleRule();
        QVERIFY(DbManager::addToDb(&saved));
        NetlinkFixture link;
        link.dynamicListUnreachable = true;
        PacksReceiver receiver;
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
        Rule first = exampleRule(), second = first;
        second.ip_src = "192.0.2.13";
        first.host_name_src = "rotating.test";
        second.host_name_src = "second.test";
        rotatingAddresses = {QHostAddress(first.ip_src)};
        secondHostAddresses = {QHostAddress(second.ip_src)};
        QVERIFY(DbManager::addRules({&first, &second}));
        NetlinkFixture link;
        PacksReceiver receiver;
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
        Rule named = exampleRule(), literal = named;
        named.host_name_src = "rotating.test";
        literal.ip_src = "-";
        rotatingAddresses = {QHostAddress(named.ip_src)};
        QVERIFY(DbManager::addRules({&named, &literal}));
        QSemaphore resolving, continueLookup;
        NetlinkFixture link;
        PacksReceiver receiver;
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
        Rule deny = exampleRule(), allow = deny;
        deny.host_name_src = "rotating.test";
        allow.ip_src = "-";
        allow.action = _ACCEPT;
        rotatingAddresses = {QHostAddress(deny.ip_src)};
        QVERIFY(DbManager::addRules({&deny, &allow}));
        NetlinkFixture link;
        PacksReceiver receiver;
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
        Rule saved = exampleRule();
        saved.host_name_src = "rotating.test";
        rotatingAddresses = {QHostAddress(saved.ip_src)};
        QVERIFY(DbManager::addToDb(&saved));
        NetlinkFixture link;
        PacksReceiver receiver;
        const auto runtime = bindAdsApplication(receiver, &link.manager());
        auto &application = *runtime;
        MainWindow window(nullptr, application);
        window.findChild<QAction *>("rules")->trigger();
        auto *form = window.findChild<RulesForm *>();
        auto *grid = form->findChild<QTableWidget *>("tableWidget");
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
        form->findChild<QPushButton *>("pushButton_3")->click();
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
        const auto rule = presentRule(created.rows.first());
        QCOMPARE(link.savedRules.size(), 1);
        QVERIFY(executeSql("db_firewall.sqlite", {"UPDATE rule SET " + assignment}));
        bool ok = true;
        std::unique_ptr<QList<Rule *>> loaded(DbManager::getRulesFromDb(&ok));
        const auto count = loaded->size();
        qDeleteAll(*loaded);
        QVERIFY(!ok);
        QCOMPARE(count, 0);

        QList<Rule> previous{rule};
        const auto corruptedDb = readFile("db_firewall.sqlite");
        QVERIFY(!DbManager::loadBootPolicy("db_firewall.sqlite", previous));
        QCOMPARE(previous.size(), 1);
        QCOMPARE(previous.first().id_rule, rule.id_rule);
        QCOMPARE(readFile("db_firewall.sqlite"), corruptedDb);

        link.clearSentCommands();
        PacksReceiver receiver;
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

    void bootPolicyLoadsLegacyRowsWithoutChangingTheDatabase() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        const QString file = "db_firewall.sqlite";
        QVERIFY(executeSql(file, {
            "CREATE TABLE rule (id_rule INTEGER PRIMARY KEY, in_out INTEGER, ip_src TEXT, ip_dest TEXT, "
            "port_src INTEGER, port_dest INTEGER, proto INTEGER, action INTEGER, dest_name TEXT, src_name TEXT)",
            "INSERT INTO rule VALUES (2,1,'192.0.2.12','-',-1,80,1,0,'-','legacy.test')",
            "INSERT INTO rule VALUES (4,1,'-','-',-1,80,1,1,'-','-')",
            "INSERT INTO rule VALUES (6,1,'192.0.2.13','-',-1,80,1,0,'-','legacy.test')",
        }));
        const auto before = readFile(file);
        QList<Rule> rules;
        QVERIFY(DbManager::loadBootPolicy(file, rules));
        QCOMPARE(rules.size(), 3);
        QCOMPARE(readFile(file), before);
        NetlinkFixture link;
        QCOMPARE(link.manager().replaceSavedRules(rules), NetLinkManager::PolicyResult::Applied);
        QCOMPARE(link.savedRules.at(0).id_rule, 2);
        QCOMPARE(link.savedRules.at(1).id_rule, 6);
        QCOMPARE(link.savedRules.at(2).id_rule, 4);
        QVERIFY(!DbManager::loadBootPolicy("missing.sqlite", rules));
        QVERIFY(!QFileInfo::exists("missing.sqlite"));
        bool ok = false;
        std::unique_ptr<QList<Rule *>> migrated(DbManager::getRulesFromDb(&ok, false, false));
        const auto migratedCount = migrated->size();
        qDeleteAll(*migrated);
        QVERIFY(ok);
        QCOMPARE(migratedCount, 3);
    }

    void bootPolicyRejectsDamagedTableWithoutChangingTheSnapshot_data() {
        QTest::addColumn<QString>("change");
        QTest::newRow("missing-rules") << QString("DROP TABLE rule");
        QTest::newRow("bad-saved-port") << QString("UPDATE rule SET port_src=65536");
        QTest::newRow("missing-sequence-column")
            << QString("ALTER TABLE rule_sequence RENAME COLUMN next_id TO old");
        QTest::newRow("missing-selector-key")
            << QString("ALTER TABLE dns_group RENAME COLUMN group_key TO old");
        QTest::newRow("missing-exclusion-source")
            << QString("ALTER TABLE dns_exclusion RENAME COLUMN src TO old");
        QTest::newRow("missing-endpoint-side")
            << QString("ALTER TABLE dns_endpoint RENAME COLUMN side TO old");
    }

    void bootPolicyRejectsDamagedTableWithoutChangingTheSnapshot() {
        QFETCH(QString, change);
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        Rule existing = exampleRule();
        QVERIFY(DbManager::addToDb(&existing));
        const QString path = "db_firewall.sqlite";
        QVERIFY(executeSql(path, {change}));
        const auto damaged = readFile(path);
        QList<Rule> previous{existing};
        QVERIFY(!DbManager::loadBootPolicy(path, previous, true));
        QCOMPARE(previous.size(), 1);
        QCOMPARE(previous.first().id_rule, existing.id_rule);
        QCOMPARE(readFile(path), damaged);
    }

    void failingRuleBatchLeavesTheSavedAndActivePoliciesIntact_data() {
        QTest::addColumn<QString>("failure");
        QTest::newRow("invalid-next-id") << QString("UPDATE rule_sequence SET next_id=0");
        QTest::newRow("id-space-exhausted") << QString("UPDATE rule_sequence SET next_id=2147483648");
        QTest::newRow("sequence-write-rejected")
            << QString("CREATE TRIGGER fail_update BEFORE UPDATE ON rule_sequence "
                       "BEGIN SELECT RAISE(ABORT,'sequence not writable'); END");
        QTest::newRow("second-rule-rejected")
            << QString("CREATE TRIGGER fail_insert BEFORE INSERT ON rule WHEN NEW.port_src=1234 "
                       "BEGIN SELECT RAISE(ABORT,'rule not writable'); END");
    }

    void failingRuleBatchLeavesTheSavedAndActivePoliciesIntact() {
        QFETCH(QString, failure);
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        NetlinkFixture link;
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&link.manager()));
        const auto created = operations.add({*ruleCriteria(exampleRule())});
        QVERIFY(created.persisted);
        const auto existing = presentRule(created.rows.first());
        const QString path = "db_firewall.sqlite";
        QVERIFY(executeSql(path, {failure}));
        Rule first = exampleRule(), second = exampleRule();
        first.port_src = 1233;
        second.port_src = 1234;
        link.clearSentCommands();
        const auto result = operations.add({*ruleCriteria(first), *ruleCriteria(second)});
        QCOMPARE(result.status, PolicyOperations::Status::Rejected);
        QVERIFY(!result.persisted);
        QVERIFY(result.rows.isEmpty());
        QVERIFY(link.sentCommands().isEmpty());
        QList<Rule> saved;
        QVERIFY(DbManager::loadBootPolicy(path, saved));
        QCOMPARE(saved.size(), 1);
        QCOMPARE(saved.first().id_rule, existing.id_rule);
        QCOMPARE(link.savedRules.size(), 1);
        QCOMPARE(link.savedRules.first().id_rule, existing.id_rule);
    }

    void tooManySavedRulesAreRejectedAsOnePolicy() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        Rule existing = exampleRule();
        QVERIFY(DbManager::addToDb(&existing));
        const auto limit = QString::number(ADS_MAX_SAVED_RULES);
        QVERIFY(executeSql("db_firewall.sqlite", {
            "WITH RECURSIVE ids(id) AS (SELECT 2 UNION ALL SELECT id+1 FROM ids WHERE id <= " + limit +
            ") INSERT INTO rule SELECT id,1,'-','-',-1,id,1,0,'-','-',id FROM ids"
        }));
        QList<Rule> previous{existing};
        QVERIFY(!DbManager::loadBootPolicy("db_firewall.sqlite", previous));
        QCOMPARE(previous.size(), 1);
        QCOMPARE(previous.first().id_rule, existing.id_rule);
        bool ok = true;
        std::unique_ptr<QList<Rule *>> loaded(DbManager::getRulesFromDb(&ok, false, false));
        const auto count = loaded->size();
        qDeleteAll(*loaded);
        QVERIFY(!ok);
        QCOMPARE(count, 0);
    }

    void damagedDnsSelectorDoesNotBecomeAnInactiveRule_data() {
        QTest::addColumn<QString>("key");
        QTest::addColumn<QString>("priority");
        const QJsonArray fields{"hostname.test", "", "-", "-", 1, -1, 80, 1, 0};
        const auto json = [](const QJsonArray &value) {
            return QString::fromUtf8(QJsonDocument(value).toJson(QJsonDocument::Compact));
        };
        const auto badField = [&](const char *name, int index, const QJsonValue &value) {
            auto invalid = fields;
            invalid[index] = value;
            QTest::newRow(name) << json(invalid) << QString("1");
        };
        badField("zero-direction", 4, 0);
        badField("unknown-direction", 4, 3);
        badField("negative-source-port", 5, -2);
        badField("excessive-source-port", 5, 65536);
        badField("negative-destination-port", 6, -2);
        badField("excessive-destination-port", 6, 65536);
        badField("invalid-protocol", 7, -1);
        badField("unknown-protocol", 7, 4);
        badField("invalid-verdict", 8, -1);
        badField("unknown-verdict", 8, 2);
        badField("icmp-with-port", 7, 3);
        badField("missing-names", 0, "-");
        badField("invalid-destination", 3, "2001:db8::1");
        QTest::newRow("invalid-json") << QString("[]") << QString("1");
        QTest::newRow("negative-priority") << json(fields) << QString("-1");
        QTest::newRow("noninteger-priority") << json(fields) << QString("'invalid'");
        QTest::newRow("excessive-priority") << json(fields) << QString("2147483648");
    }

    void damagedDnsSelectorDoesNotBecomeAnInactiveRule() {
        QFETCH(QString, key);
        QFETCH(QString, priority);
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        Rule existing = exampleRule();
        QVERIFY(DbManager::addToDb(&existing));
        QVERIFY(executeSql("db_firewall.sqlite", {
            QString("INSERT INTO dns_group VALUES ('%1',%2)").arg(key, priority)
        }));
        const auto before = readFile("db_firewall.sqlite");
        bool ok = true;
        std::unique_ptr<QList<Rule *>> loaded(DbManager::getRulesFromDb(&ok, false, true));
        const auto count = loaded->size();
        qDeleteAll(*loaded);
        QVERIFY(!ok);
        QCOMPARE(count, 0);
        QCOMPARE(readFile("db_firewall.sqlite"), before);
    }

    void legacyUnresolvedSelectorGetsOnePriorityBeforeItAcquiresAddresses() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        Rule earlier = exampleRule();
        QVERIFY(DbManager::addToDb(&earlier));
        QVERIFY(executeSql("db_firewall.sqlite", {
            "DROP TABLE dns_group",
            "CREATE TABLE dns_group (group_key TEXT PRIMARY KEY)",
            "INSERT INTO dns_group VALUES ('[\"rotating.test\",\"\",\"-\",\"-\",1,80,-1,1,0]')",
        }));
        const auto read = [](bool refresh) {
            bool ok = false;
            std::unique_ptr<QList<Rule *>> loaded(DbManager::getRulesFromDb(&ok, refresh, true));
            QList<Rule> snapshot;
            if (ok)
                for (const auto *row : *loaded)
                    snapshot.append(*row);
            qDeleteAll(*loaded);
            return snapshot;
        };
        const auto unresolved = read(false);
        QCOMPARE(unresolved.size(), 2);
        QCOMPARE(unresolved.last().id_rule, 0);
        const auto priority = unresolved.last().priority;
        QVERIFY(priority > earlier.priority);
        Rule later = exampleRule();
        later.action = _ACCEPT;
        later.ip_src = "-";
        QVERIFY(DbManager::addToDb(&later));
        rotatingAddresses = {QHostAddress("192.0.2.15"), QHostAddress("192.0.2.16")};
        const auto resolved = read(true);
        QCOMPARE(resolved.size(), 4);
        QCOMPARE(resolved.at(0).priority, priority);
        QCOMPARE(resolved.at(1).priority, priority);
        QVERIFY(later.priority > priority);
    }

    void concurrentPolicyWriterPreventsReadingOrReplacingTheSnapshot() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        NetlinkFixture link;
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&link.manager()));
        const auto created = operations.add({*ruleCriteria(exampleRule())});
        QVERIFY(created.persisted);
        const auto saved = presentRule(created.rows.first());
        link.clearSentCommands();
        QLockFile writer("db_firewall.sqlite.policy.lock");
        QVERIFY(writer.tryLock(0));
        bool ok = true;
        std::unique_ptr<QList<Rule *>> loaded(DbManager::getRulesFromDb(&ok, true, true));
        const auto count = loaded->size();
        qDeleteAll(*loaded);
        QVERIFY(!ok);
        QCOMPARE(count, 0);
        QCOMPARE(operations.remove(policy::RuleId{saved.id_rule}).status, PolicyOperations::Status::Rejected);
        QVERIFY(link.sentCommands().isEmpty());
        QCOMPARE(link.savedRules.size(), 1);
        writer.unlock();
        QCOMPARE(operations.remove(policy::RuleId{saved.id_rule}).status, PolicyOperations::Status::Applied);
        QVERIFY(link.savedRules.isEmpty());
    }

    void savedPolicyIsRetriedAfterTheKernelBecomesAvailable() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        Rule rule = exampleRule();
        QVERIFY(DbManager::addToDb(&rule));
        NetlinkFixture link;
        link.failSend = true;
        PacksReceiver receiver;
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
        QVERIFY(DbManager::addRules({}));
        NetlinkFixture link;
        link.acknowledgement = false;
        PacksReceiver receiver;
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

    void netlinkSerializesCommandsAndDecodesDynamicRules() {
        NetlinkFixture fixture;
        Rule rule = exampleRule();
        rule.id_rule = 9;
        auto &link = fixture.manager();
        QVERIFY(link.sendRuleToKernel(&rule));
        QCOMPARE(fixture.sentCommands().last().wireLength, unsigned(NLMSG_HDRLEN + GENL_HDRLEN + NLA_HDRLEN + 12 * 4));
        auto command = fixture.sentCommands().last();
        QCOMPARE(command.action, ADD_RULE_COMMAND);
        QCOMPARE(command.ruleId, 9);
        QCOMPARE(command.source, rule.ip_src);
        QVERIFY(command.destination.isNull());
        QCOMPARE(command.destinationPort, -1);
        QCOMPARE(command.direction, 1u);
        QCOMPARE(command.protocol, 1u);
        QCOMPARE(command.verdict, unsigned(_DROP));
        link.updateRuleInKernel(&rule);
        QCOMPARE(fixture.sentCommands().last().action, UPDATE_RULE_COMMAND);
        link.deleteRuleFromKernel(&rule);
        QCOMPARE(fixture.sentCommands().last().action, DELETE_RULE_COMMAND);

        fixture.acknowledgement = false;
        QVERIFY(!link.sendCommand(Command{PAUSE_COMMAND}));
        fixture.acknowledgement = true;
        QVERIFY(link.sendCommand(Command{START_COMMAND}));

        fixture.dynamicRules = {{-2, 2, 0xc0000201, 53, 0xc6336402, -1, 2, _DROP}};
        QList<Rule *> rules;
        link.getDynamicRulesFromKernel(&rules);
        QCOMPARE(fixture.sentCommands().last().action, GET_DYNAMIC_RULES_COMMAND);
        QCOMPARE(rules.size(), 1);
        std::unique_ptr<Rule> loaded(rules.first());
        QCOMPARE(loaded->id_rule, -2);
        QCOMPARE(loaded->ip_src, QString("192.0.2.1"));
        QCOMPARE(loaded->ip_dest, QString("198.51.100.2"));
        QCOMPARE(loaded->port_src, 53);
        QCOMPARE(loaded->port_dest, -1);
        QCOMPARE(loaded->host_name_src, QString("-"));
    }

    void literalZeroAndAnyAddressRemainDistinctAcrossTheEditorAndKernel() {
        QList<Rule *> rules;
        AddRuleForm editor(nullptr, &rules);
        auto expected = exampleRule();
        expected.ip_src = "0.0.0.0";
        setRuleEditor(editor, expected);
        QCOMPARE(editor.result(), int(QDialog::Accepted));
        QCOMPARE(rules.size(), 1);
        std::unique_ptr<Rule> rule(rules.takeFirst());
        rule->id_rule = -3;
        NetlinkFixture fixture;
        fixture.trackRules = true;
        QVERIFY(fixture.manager().sendRuleToKernel(rule.get()));
        QCOMPARE(fixture.sentCommands().last().source, QString("0.0.0.0"));
        QCOMPARE(fixture.sentCommands().last().addressFlags, ADS_RULE_ANY_DESTINATION);
        QVERIFY(fixture.manager().getDynamicRulesFromKernel(&rules));
        QCOMPARE(rules.size(), 1);
        std::unique_ptr<Rule> loaded(rules.takeFirst());
        QCOMPARE(loaded->ip_src, QString("0.0.0.0"));
        QCOMPARE(loaded->ip_dest, QString("-"));
    }

    void icmpRuleWithPortsIsRejectedBeforeItCanBeSaved() {
        QList<Rule *> rules;
        AddRuleForm editor(nullptr, &rules);
        auto rule = exampleRule();
        rule.proto = 3;
        QString message;
        answerMessageBox(QMessageBox::Ok, &message);
        setRuleEditor(editor, rule);
        QVERIFY(rules.isEmpty());
        QVERIFY(message.contains("both ports"));
        NetlinkFixture fixture;
        rule.id_rule = -1;
        QVERIFY(!fixture.manager().sendRuleToKernel(&rule));
        QVERIFY(fixture.sentCommands().isEmpty());
        rule.port_src = -1;
        setRuleEditor(editor, rule);
        QCOMPARE(editor.result(), int(QDialog::Accepted));
        QCOMPARE(rules.size(), 1);
        qDeleteAll(rules);
    }

    void ruleListRetriesFromTheStartIfAPageBelongsToAnOlderSnapshot() {
        NetlinkFixture fixture;
        fixture.invalidatePageOnce = true;
        for (int i = 1; i <= 2 * ADS_RULES_PER_PAGE + 3; ++i)
            fixture.dynamicRules.append({-i, 1, 0xc0000201, -1, 0, i, 2, _DROP, ADS_RULE_ANY_DESTINATION});
        QList<Rule *> loaded;
        QVERIFY(fixture.manager().getDynamicRulesFromKernel(&loaded));
        QList<int> ids;
        for (const Rule *rule : loaded)
            ids << rule->id_rule;
        qDeleteAll(loaded);
        QCOMPARE(ids.size(), fixture.dynamicRules.size());
        for (int i = 0; i < ids.size(); ++i)
            QCOMPARE(ids.at(i), -1 - i);
        QList<uint> offsets;
        for (const auto &command : fixture.sentCommands())
            offsets << command.listOffset;
        QCOMPARE(offsets, (QList<uint>{0, ADS_RULES_PER_PAGE, 0, ADS_RULES_PER_PAGE, 2 * ADS_RULES_PER_PAGE}));
    }

    void ruleListLeavesThePreviousViewIntactIfReadingTheNextPageFails_data() {
        QTest::addColumn<int>("fault");
        using Fault = NetlinkFixture::PageFault;
        QTest::newRow("missing-reply") << int(Fault::Missing);
        QTest::newRow("truncated-reply") << int(Fault::Truncated);
        QTest::newRow("inconsistent-snapshot") << int(Fault::WrongGeneration);
        QTest::newRow("invalid-count") << int(Fault::InvalidCount);
        QTest::newRow("repeated-page") << int(Fault::RepeatedOffset);
    }

    void ruleListLeavesThePreviousViewIntactIfReadingTheNextPageFails() {
        QFETCH(int, fault);
        NetlinkFixture fixture;
        fixture.pageFault = static_cast<NetlinkFixture::PageFault>(fault);
        for (int i = 1; i <= 2 * ADS_RULES_PER_PAGE + 1; ++i)
            fixture.dynamicRules.append({-i, 1, 0xc0000201, -1, 0, i, 2, _DROP, ADS_RULE_ANY_DESTINATION});
        Rule existing = exampleRule();
        QList<Rule *> visible{&existing};
        const bool read = fixture.manager().getDynamicRulesFromKernel(&visible);
        const bool retained = visible.removeOne(&existing);
        const bool addedPartialPage = !visible.isEmpty();
        qDeleteAll(visible);
        QVERIFY(!read);
        QVERIFY(retained);
        QVERIFY(!addedPartialPage);
        QCOMPARE(fixture.sentCommands().size(), 2);
        QCOMPARE(fixture.sentCommands().last().listOffset, unsigned(ADS_RULES_PER_PAGE));
    }

    void continuallyChangingPolicyNeverPublishesACollectionOfMixedPages() {
        NetlinkFixture fixture;
        fixture.invalidateEveryPage = true;
        for (int i = 1; i <= ADS_RULES_PER_PAGE + 1; ++i)
            fixture.savedRules.append({i, 1, 0xc0000201, -1, 0, i, 2, _DROP, ADS_RULE_ANY_DESTINATION});
        QList<Rule *> visible;
        const bool read = fixture.manager().getSavedRulesFromKernel(&visible);
        const auto count = visible.size();
        qDeleteAll(visible);
        QVERIFY(!read);
        QCOMPARE(count, 0);
        QCOMPARE(fixture.sentCommands().size(), 6);
        fixture.invalidateEveryPage = false;
        const bool recovered = fixture.manager().getSavedRulesFromKernel(&visible);
        const auto recoveredCount = visible.size();
        qDeleteAll(visible);
        QVERIFY(recovered);
        QCOMPARE(recoveredCount, ADS_RULES_PER_PAGE + 1);
    }

    void discardedNetlinkFamilyIsDiscoveredAgain_data() {
        QTest::addColumn<int>("error");
        QTest::addColumn<int>("discoveries");
        QTest::newRow("unregistered-family") << ENOENT << 2;
        QTest::newRow("changed-family") << EOPNOTSUPP << 2;
        QTest::newRow("changed-family-command") << EINVAL << 2;
        QTest::newRow("denied-request") << EACCES << 1;
    }

    void discardedNetlinkFamilyIsDiscoveredAgain() {
        QFETCH(int, error);
        QFETCH(int, discoveries);
        NetlinkFixture fixture;
        AdsFirewallState status{};
        QVERIFY(fixture.manager().getFirewallState(status));
        QCOMPARE(fixture.discoveries, 1);
        fixture.familyError = error;
        QVERIFY(!fixture.manager().getFirewallState(status));
        QVERIFY(fixture.manager().getFirewallState(status));
        QCOMPARE(fixture.discoveries, discoveries);
    }

    void netlinkRejectsNonBooleanFirewallStates() {
        NetlinkFixture fixture;
        const auto initial = fixture.firewall;
        for (auto field : {&AdsFirewallState::enabled, &AdsFirewallState::configured,
                           &AdsFirewallState::policy_ready, &AdsFirewallState::hooks_active}) {
            fixture.firewall = initial;
            fixture.firewall.*field = 2;
            AdsFirewallState status{};
            QVERIFY(!fixture.manager().getFirewallState(status));
        }
        fixture.firewall = initial;
        AdsFirewallState status{};
        QVERIFY(fixture.manager().getFirewallState(status));
        QCOMPARE(status.hooks_active, initial.hooks_active);
    }

    void failedNetlinkSocketInitializationClosesTheDescriptor_data() {
        QTest::addColumn<int>("failure");
        using Failure = NetlinkFixture::SocketFailure;
        QTest::newRow("bind") << int(Failure::Bind);
        QTest::newRow("receive-timeout") << int(Failure::ReceiveTimeout);
        QTest::newRow("send-timeout") << int(Failure::SendTimeout);
    }

    void failedNetlinkSocketInitializationClosesTheDescriptor() {
        QFETCH(int, failure);
        NetlinkFixture fixture(static_cast<NetlinkFixture::SocketFailure>(failure));
        QVERIFY(fixture.closed);
        QList<Rule *> saved;
        const bool read = fixture.manager().getSavedRulesFromKernel(&saved);
        qDeleteAll(saved);
        QVERIFY(!read);
        QVERIFY(fixture.sentCommands().isEmpty());
    }

    void netlinkRecoversWhenAPreviouslyUnavailableSocketCanBeBound() {
        using Failure = NetlinkFixture::SocketFailure;
        NetlinkFixture fixture(Failure::Bind);
        QVERIFY(fixture.closed);
        fixture.socketFailure = Failure::None;
        AdsFirewallState status{};
        QVERIFY(fixture.manager().getFirewallState(status));
        QCOMPARE(status.configured, fixture.firewall.configured);
        QCOMPARE(fixture.discoveries, 1);
    }

    void explicitKernelPermissionErrorRejectsReplacementWithoutReadBack() {
        NetlinkFixture fixture;
        fixture.discardReplacement = true;
        fixture.familyError = EPERM;
        QCOMPARE(fixture.manager().replaceSavedRules({}), NetLinkManager::PolicyResult::Rejected);
        QCOMPARE(fixture.sentCommands().size(), 1);
        QCOMPARE(fixture.sentCommands().first().action, REPLACE_SAVED_RULES_COMMAND);
    }

    void netlinkRejectsInvalidRulesBeforeReplacingAnInstalledPolicy() {
        NetlinkFixture fixture;
        auto valid = exampleRule();
        valid.id_rule = 1;
        QCOMPARE(fixture.manager().replaceSavedRules({valid}), NetLinkManager::PolicyResult::Applied);
        fixture.clearSentCommands();
        QList<Rule> invalid;
        const auto add = [&](auto field, auto value) {
            auto candidate = valid;
            candidate.*field = value;
            invalid.append(std::move(candidate));
        };
        add(&Rule::id_rule, 0);
        add(&Rule::in_out, 3u);
        add(&Rule::proto, 4u);
        add(&Rule::action, 2u);
        add(&Rule::port_src, -2);
        add(&Rule::port_src, 65536);
        add(&Rule::port_dest, -2);
        add(&Rule::port_dest, 65536);
        add(&Rule::ip_src, QString("192.0.2.invalid"));
        add(&Rule::ip_dest, QString("2001:db8::1"));
        add(&Rule::proto, 3u); // The UDP/TCP port constraint is invalid for ICMP.
        auto icmp = valid;
        icmp.proto = 3;
        icmp.port_src = -1;
        icmp.port_dest = 80;
        invalid.append(icmp);
        for (const auto &candidate : invalid)
            QCOMPARE(fixture.manager().replaceSavedRules({candidate}), NetLinkManager::PolicyResult::Rejected);
        QList<Rule> tooMany;
        for (int i = 0; i <= ADS_MAX_SAVED_RULES; ++i)
            tooMany.append(valid);
        QCOMPARE(fixture.manager().replaceSavedRules(tooMany),
                 NetLinkManager::PolicyResult::Rejected);
        QVERIFY(fixture.sentCommands().isEmpty());
        QCOMPARE(fixture.savedRules.size(), 1);
        QCOMPARE(fixture.savedRules.first().id_rule, valid.id_rule);
    }

    void netlinkReturnsFailureWhenSendOrReplyFails() {
        NetlinkFixture fixture;
        fixture.failSend = true;
        QVERIFY(!fixture.manager().sendCommand(Command{PAUSE_COMMAND}));
        QVERIFY(fixture.sentCommands().isEmpty());
        fixture.failSend = false;
        fixture.staleReply = true;
        QVERIFY(!fixture.manager().sendCommand(Command{PAUSE_COMMAND}));
        fixture.staleReply = false;
        QVERIFY(fixture.manager().sendCommand(Command{START_COMMAND}));
    }

    void mainWindowLoadsPersistedRulesAndUsesTheSuppliedManager() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter("ADS"));
        QVERIFY(copyDatabaseFixture());
        QVERIFY(writeReceiverFiles(receiverSettings));
        Rule persisted = exampleRule();
        DbManager::addToDb(&persisted);
        QVERIFY(persisted.id_rule > 0);
        NetlinkFixture fixture;
        PacksReceiver receiver;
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
        auto *table = form->findChild<QTableWidget *>("tableWidget");
        QVERIFY(!table->findItems(QString::number(persisted.id_rule), Qt::MatchExactly).isEmpty());

        auto newRule = exampleRule();
        newRule.port_dest = 8443;
        answerRuleEditor([&](AddRuleForm &editor) { setRuleEditor(editor, newRule); });
        form->findChild<QPushButton *>("pushButton")->click();
        QTRY_VERIFY(!form->isOperationActive());
        QCOMPARE(fixture.sentCommands().last().action, REPLACE_SAVED_RULES_COMMAND);
        QCOMPARE(fixture.savedRules.last().dest_port, 8443);
    }

    void rulesFormShowsWildcardsAndDeletesConfirmedDynamicRule() {
        NetlinkFixture fixture;
        Rule user = exampleRule();
        user.id_rule = 4;
        Rule automatic = exampleRule();
        automatic.id_rule = -13;
        automatic.in_out = 2;
        automatic.proto = 2;
        QList<Rule *> users{&user};
        fixture.trackRules = true;
        QVERIFY(fixture.manager().sendRuleToKernel(&automatic));
        AutomaticRules automaticRules(bindPolicyKernel(&fixture.manager()));
        QVERIFY(automaticRules.loadInitial());
        fixture.clearSentCommands();
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&fixture.manager()));
        RulesForm form(nullptr, &users, operations, &automaticRules);
        auto *userTable = form.findChild<QTableWidget *>("tableWidget");
        auto *dynamicTable = form.findChild<QTableWidget *>("tableWidget_2");
        QCOMPARE(userTable->rowCount(), 1);
        QCOMPARE(dynamicTable->rowCount(), 1);
        QVERIFY(userTable->isColumnHidden(0));
        QCOMPARE(rowText(*userTable, 0), (QStringList{"4", "Input", "192.0.2.12", "80",
                                                      "Any", "Any", "TCP", "Deny", "-", "-"}));
        QCOMPARE(rowText(*dynamicTable, 0), (QStringList{"13", "Output", "192.0.2.12", "80",
                                                        "Any", "Any", "UDP", "Deny", "-", "-"}));
        dynamicTable->setCurrentCell(0, 0);
        auto *remove = form.findChild<QPushButton *>("pushButton_6");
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
        QList<Rule *> users;
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&fixture.manager()));
        RulesForm form(nullptr, &users, operations);
        auto *table = form.findChild<QTableWidget *>("tableWidget");
        QTimer::singleShot(0, [] {
            if (auto *editor = qobject_cast<AddRuleForm *>(QApplication::activeModalWidget())) {
                editor->findChild<QLineEdit *>("lineEditSrcAddr")->setText("192.0.2.12");
                editor->findChild<QCheckBox *>("checkBoxDstAAny")->click();
                editor->findChild<QCheckBox *>("checkBoxSrcPortAny")->click();
                editor->findChild<QSpinBox *>("spinBoxDstPort")->setValue(443);
                editor->findChild<QPushButton *>("pushButtonOk")->click();
            }
        });
        form.findChild<QPushButton *>("pushButton")->click();
        QTRY_VERIFY(!form.isOperationActive());
        QCOMPARE(users.size(), 1);
        const int createdId = users.first()->id_rule;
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
        form.findChild<QPushButton *>("pushButton_2")->click();
        QTRY_VERIFY(!form.isOperationActive());
        QCOMPARE(table->item(0, 5)->text(), QString("8443"));
        QCOMPARE(fixture.sentCommands().size(), 2);
        QCOMPARE(fixture.sentCommands().at(1).action, REPLACE_SAVED_RULES_COMMAND);
        QCOMPARE(fixture.savedRules.first().dest_port, 8443);
        std::unique_ptr<QList<Rule *>> reloaded(DbManager::getRulesFromDb());
        QCOMPARE(reloaded->first()->id_rule, createdId);
        QCOMPARE(reloaded->first()->port_dest, 8443);
        qDeleteAll(*reloaded);

        table->setCurrentCell(0, 5);
        answerMessageBox();
        form.findChild<QPushButton *>("pushButton_3")->click();
        QTRY_VERIFY(!form.isOperationActive());
        QCOMPARE(table->rowCount(), 0);
        QVERIFY(users.isEmpty());
        QCOMPARE(fixture.sentCommands().size(), 3);
        QCOMPARE(fixture.sentCommands().last().action, REPLACE_SAVED_RULES_COMMAND);
        QVERIFY(fixture.savedRules.isEmpty());
        reloaded.reset(DbManager::getRulesFromDb());
        for (const Rule *rule : *reloaded)
            QVERIFY(rule->id_rule != createdId);
        qDeleteAll(*reloaded);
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
        Rule input{0, 1, "192.0.2.12", "198.51.100.12", protocol == 3 ? -1 : 80,
                   protocol == 3 ? -1 : 443, protocol, _DROP, "-", "-"};
        Rule output{0, 2, "-", "-", -1, -1, protocol, _ACCEPT, "-", "-"};
        const Rule initial = wildcards ? output : input;
        const Rule modified = wildcards ? input : output;
        const auto expected = [&](const Rule &rule, int id) {
            return QStringList{QString::number(id), rule.in_out == 1 ? "Input" : "Output",
                rule.ip_src == "-" ? "Any" : rule.ip_src,
                rule.port_src == -1 ? "Any" : QString::number(rule.port_src),
                rule.ip_dest == "-" ? "Any" : rule.ip_dest,
                rule.port_dest == -1 ? "Any" : QString::number(rule.port_dest),
                label, rule.action == _DROP ? "Deny" : "Accept", "-", "-"};
        };

        Rule automatic = initial;
        automatic.id_rule = -3;
        QList<Rule *> users;
        fixture.trackRules = true;
        QVERIFY(fixture.manager().sendRuleToKernel(&automatic));
        AutomaticRules automaticRules(bindPolicyKernel(&fixture.manager()));
        QVERIFY(automaticRules.loadInitial());
        fixture.clearSentCommands();
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&fixture.manager()));
        RulesForm first(nullptr, &users, operations, &automaticRules);
        answerRuleEditor([&](AddRuleForm &editor) { setRuleEditor(editor, initial); });
        first.findChild<QPushButton *>("pushButton")->click();
        QTRY_VERIFY(!first.isOperationActive());
        QCOMPARE(users.size(), 1);
        std::unique_ptr<Rule> stored(users.first());
        auto *table = first.findChild<QTableWidget *>("tableWidget");
        QCOMPARE(rowText(*table, 0), expected(initial, stored->id_rule));
        QCOMPARE(rowText(*first.findChild<QTableWidget *>("tableWidget_2"), 0), expected(initial, 3));

        RulesForm reloaded(nullptr, &users, operations, &automaticRules);
        table = reloaded.findChild<QTableWidget *>("tableWidget");
        QCOMPARE(rowText(*table, 0), expected(initial, stored->id_rule));
        table->setCurrentCell(0, 5);
        answerRuleEditor([&](AddRuleForm &editor) { setRuleEditor(editor, modified); });
        reloaded.findChild<QPushButton *>("pushButton_2")->click();
        QTRY_VERIFY(!reloaded.isOperationActive());
        QCOMPARE(rowText(*table, 0), expected(modified, stored->id_rule));
        QCOMPARE(fixture.sentCommands().size(), 2);
    }

    void editingAnActivelySortedColumnKeepsFieldsWithTheirRuleId() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter("ADS"));
        QVERIFY(copyDatabaseFixture());
        Rule first = exampleRule(), second = first;
        second.ip_src = "192.0.2.80";
        second.port_dest = 100;
        QVERIFY(DbManager::addToDb(&first));
        QVERIFY(DbManager::addToDb(&second));
        NetlinkFixture link;
        QList<Rule *> users{&first, &second}, dynamic;
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&link.manager()));
        RulesForm form(nullptr, &users, operations);
        auto *table = form.findChild<QTableWidget *>("tableWidget");
        table->sortItems(2, Qt::AscendingOrder);
        table->setCurrentCell(0, 2);
        Rule edited = first;
        edited.ip_src = "192.0.2.99";
        edited.port_dest = 443;
        answerRuleEditor([&](AddRuleForm &editor) { setRuleEditor(editor, edited); });
        form.findChild<QPushButton *>("pushButton_2")->click();
        QTRY_VERIFY(!form.isOperationActive());
        QCOMPARE(table->item(0, 0)->text().toInt(), second.id_rule);
        QCOMPARE(table->item(0, 5)->text().toInt(), 100);
        QCOMPARE(table->item(1, 0)->text().toInt(), first.id_rule);
        QCOMPARE(table->item(1, 5)->text().toInt(), 443);
    }

    void rulesFormCancelledActionsLeaveTheVisibleRuleAndKernelUnchanged() {
        NetlinkFixture fixture;
        Rule rule = exampleRule();
        rule.id_rule = 4;
        QList<Rule *> users{&rule};
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&fixture.manager()));
        RulesForm form(nullptr, &users, operations);
        auto *table = form.findChild<QTableWidget *>("tableWidget");
        const auto before = rowText(*table, 0);
        form.findChild<QPushButton *>("pushButton_2")->click();
        QTRY_VERIFY(!form.isOperationActive());
        form.findChild<QPushButton *>("pushButton_3")->click();
        QTRY_VERIFY(!form.isOperationActive());
        form.findChild<QPushButton *>("pushButton_6")->click();

        const auto cancel = [](AddRuleForm &editor) {
            editor.findChild<QPushButton *>("pushButtonCancel")->click();
        };
        answerRuleEditor(cancel);
        form.findChild<QPushButton *>("pushButton")->click();
        QTRY_VERIFY(!form.isOperationActive());
        table->setCurrentCell(0, 5);
        answerRuleEditor(cancel);
        form.findChild<QPushButton *>("pushButton_2")->click();
        QTRY_VERIFY(!form.isOperationActive());
        answerMessageBox(QMessageBox::Cancel);
        form.findChild<QPushButton *>("pushButton_3")->click();
        QTRY_VERIFY(!form.isOperationActive());
        QCOMPARE(table->rowCount(), 1);
        QCOMPARE(rowText(*table, 0), before);
        QVERIFY(fixture.sentCommands().isEmpty());
    }

    void editingToAnExistingRuleShowsADuplicateWarning() {
        NetlinkFixture fixture;
        Rule first = exampleRule(), second = exampleRule();
        first.id_rule = 4;
        second.id_rule = 5;
        first.port_src = 8000;
        QList<Rule *> users{&first, &second}, dynamic;
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&fixture.manager()));
        RulesForm form(nullptr, &users, operations);
        auto *table = form.findChild<QTableWidget *>("tableWidget");
        const int row = table->findItems("4", Qt::MatchExactly).first()->row();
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
        form.findChild<QPushButton *>("pushButton_2")->click();
        QTRY_VERIFY(!form.isOperationActive());
        QCOMPARE(warning, QString("The rule already exists!"));
        QCOMPARE(rowText(*table, row), before);
        QVERIFY(fixture.sentCommands().isEmpty());
    }
};

QTEST_MAIN(AdsPolicyTest)
#include "test_ads_policy.moc"
