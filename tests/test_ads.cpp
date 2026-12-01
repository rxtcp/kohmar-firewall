#include "ADS/addruleform.h"
#include "ADS/ads_settings_dialog.h"
#include "ADS/anomaly_frame.h"
#include "ADS/learning_flow_dialog.h"
#include "ADS/learning_tcp_dialog.h"
#include "ADS/rulesform.h"
#include "ADS/mainwindow.h"
#include "Common/dbmanager.h"
#include "netlink_fixture.h"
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
#include <QPushButton>
#include <QRadioButton>
#include <QSpinBox>
#include <QStatusBar>
#include <QTableWidget>
#include <QSlider>
#include <QTimer>
#include <csignal>
#include <linux/genetlink.h>
#include <sys/resource.h>

// Keep these cases independent of DNS and let the existing numeric-address cases
// continue through the production resolver.
static QList<QHostAddress> rotatingAddresses;
extern "C" QList<QHostAddress> __real__ZN14AdressResolver7resolveE7QString(QString);
extern "C" QList<QHostAddress> __wrap__ZN14AdressResolver7resolveE7QString(QString host) {
    if (host == "rotating.test") return rotatingAddresses;
    if (host == "source.test")
        return {QHostAddress("192.0.2.90"), QHostAddress("192.0.2.91")};
    if (host == "destination.test")
        return {QHostAddress("198.51.100.90"), QHostAddress("198.51.100.91")};
    if (host == "unresolved.test" || host == "ya.ru")
        return {};
    return __real__ZN14AdressResolver7resolveE7QString(host);
}

namespace {
Rule exampleRule() {
    return Rule{0, 1, "192.0.2.12", "-", 80, -1, 1, _DROP, "-", "-"};
}

bool copyDatabaseFixture() {
    return QDir().mkpath("../Common") &&
           QFile::copy(QStringLiteral(KOHMAR_SOURCE_DIR "/Common/db_firewall.sqlite"),
                       "../Common/db_firewall.sqlite");
}

void answerMessageBox(int response = QMessageBox::Ok, QString *text = nullptr) {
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

template <typename Action>
void answerRuleEditor(Action action) {
    QTimer::singleShot(0, [action] {
        if (auto *editor = qobject_cast<AddRuleForm *>(QApplication::activeModalWidget()))
            action(*editor);
    });
}

QStringList rowText(const QTableWidget &table, int row) {
    QStringList result;
    for (int column = 0; column < table.columnCount(); ++column)
        result << (table.item(row, column) ? table.item(row, column)->text() : QString());
    return result;
}
}

class AdsTest : public QObject {
    Q_OBJECT

private slots:
    void shippedTcpModelDistinguishesCommonStatesAndRaisesAnAlertAtItsDefaultThreshold() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QDir shipped(QStringLiteral(KOHMAR_SOURCE_DIR "/ADS"));
        for (const auto &file : shipped.entryList({"*.samples", "ads.settings"}, QDir::Files))
            QVERIFY(QFile::copy(shipped.filePath(file), file));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packets(receiver);
        MainWindow window(nullptr, nullptr, &receiver);
        auto *reader = window.findChild<AnomalyReaderTcp *>();
        auto *alerts = window.findChild<QTableWidget *>("tableWidgetTCPDetAnom");
        packets.tcp(80, false, true);
        reader->processPending();
        QCOMPARE(alerts->rowCount(), 0);
        // No TCP flags is an unobserved state in the shipped SSH sample.
        for (int i = 0; i < receiver.getTcpDepth(); ++i)
            packets.tcp(22, false, false);
        reader->processPending();
        QVERIFY(alerts->rowCount() > 0);
    }

    void rejectingTrainingDialogsRestoresDetection() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        LearningFlowDialog flow(nullptr, &receiver);
        flow.findChild<QPushButton *>("pushButton")->click();
        flow.show();
        QTest::keyClick(&flow, Qt::Key_Escape);
        QVERIFY(!receiver.getIsLearnFlow());
        LearningTcpDialog tcp(nullptr, &receiver);
        tcp.findChild<QPushButton *>("pushButton")->click();
        tcp.show();
        QVERIFY(tcp.close());
        QVERIFY(!receiver.getIsLearnTcp());
    }

    void falseFlowAlarmPersistsNormalLabelAndLowersTheLiveScore() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        QVERIFY(writeFile("flow.samples", "8\n75 28 1 0 0 0 100 20 0\n"));
        std::srand(1729);
        PacksReceiver receiver;
        PacksReceiverPacketFixture packets(receiver);
        MainWindow window(nullptr, nullptr, &receiver);
        auto *reader = window.findChild<AnomalyReaderFlow *>();
        auto *alerts = window.findChild<QTableWidget *>("tableWidgetFlowDetAnom");
        auto sendWindow = [&] {
            for (int i = 0; i < 20; ++i) packets.udp();
            reader->processPending();
        };
        sendWindow();
        QCOMPARE(alerts->rowCount(), 1);
        const double previous = alerts->item(0, 1)->text().toDouble();
        const int bytes = readFile("flow.samples").size();
        alerts->setCurrentCell(0, 1);
        window.findChild<QPushButton *>("pushButtonFalseAlarmFlow")->click();
        QCOMPARE(alerts->rowCount(), 0);
        const auto appended = readFile("flow.samples").mid(bytes).simplified().split(' ');
        QCOMPARE(appended.size(), 9);
        QCOMPARE(appended.first().toDouble(), 0.);
        sendWindow();
        QVERIFY(alerts->rowCount() == 0 || alerts->item(0, 1)->text().toDouble() < previous);
    }

    void rejectedManualRuleDoesNotEnterTheDatabaseOrGrid() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter("ADS"));
        QVERIFY(copyDatabaseFixture());
        NetlinkFixture link;
        link.acknowledgement = false;
        QList<Rule *> users, automatic;
        UnixSemaphore lock;
        RulesForm form(nullptr, &users, &automatic, &link.manager(), &lock);
        QPointer<AddRuleForm> dialog;
        answerRuleEditor([&](AddRuleForm &editor) {
            dialog = &editor;
            setRuleEditor(editor, exampleRule());
        });
        form.findChild<QPushButton *>("pushButton")->click();
        QVERIFY(dialog.isNull());
        QCOMPARE(users.size(), 0);
        QCOMPARE(form.findChild<QTableWidget *>("tableWidget")->rowCount(), 0);
        std::unique_ptr<QList<Rule *>> saved(DbManager::getRulesFromDb());
        for (auto *rule : *saved) QVERIFY(rule->ip_src != exampleRule().ip_src);
        qDeleteAll(*saved);
    }

    void refusedSecondAddressRollsBackTheWholeDnsRule() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter("ADS"));
        QVERIFY(copyDatabaseFixture());
        NetlinkFixture link;
        link.refuseRequest = 2;
        QList<Rule *> users, automatic;
        UnixSemaphore lock;
        RulesForm form(nullptr, &users, &automatic, &link.manager(), &lock);
        Rule rule = exampleRule();
        rule.ip_src = "source.test";
        answerRuleEditor([&](AddRuleForm &editor) { setRuleEditor(editor, rule); });
        form.findChild<QPushButton *>("pushButton")->click();
        QVERIFY(users.isEmpty());
        QCOMPARE(link.sent.size(), 3);
        QCOMPARE(link.sent.last().action, DELETE_RULE_COMMAND);
        QCOMPARE(link.sent.last().ruleId, link.sent.first().ruleId);
        std::unique_ptr<QList<Rule *>> stored(DbManager::getRulesFromDb());
        for (auto *r : *stored) QVERIFY(r->host_name_src != "source.test");
        qDeleteAll(*stored);
    }

    void rejectedPauseKeepsThePreviousActionAndCanBeRetried() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        NetlinkFixture link;
        PacksReceiver receiver;
        MainWindow window(nullptr, &link.manager(), &receiver);
        auto *action = window.findChild<QAction *>("run_stop_action");
        QVERIFY(action);
        link.acknowledgement = false;
        action->trigger();
        QCOMPARE(action->text(), QString("Pause"));
        QCOMPARE(link.sent.last().action, PAUSE_COMMAND);
        link.acknowledgement = true;
        action->trigger();
        QCOMPARE(action->text(), QString("Continue"));
        QCOMPARE(link.sent.last().action, PAUSE_COMMAND);
        action->trigger();
        QCOMPARE(action->text(), QString("Pause"));
        QCOMPARE(link.sent.last().action, START_COMMAND);
    }

    void lostAcknowledgementRetriesTheSameRuleId() {
        NetlinkFixture link;
        Rule r = exampleRule();
        r.id_rule = 32;
        link.lostReplies = 1;
        QVERIFY(link.manager().sendRuleToKernel(&r));
        QCOMPARE(link.sent.size(), 2);
        for (const auto &command : link.sent) QCOMPARE(command.ruleId, r.id_rule);
    }

    void lostRepliesReconcileAddEditAndDeleteAcrossTheGridDatabaseAndKernel() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter("ADS"));
        QVERIFY(copyDatabaseFixture());
        NetlinkFixture link;
        link.trackRules = true;
        QList<Rule *> users, automatic;
        UnixSemaphore lock;
        RulesForm form(nullptr, &users, &automatic, &link.manager(), &lock);
        auto *table = form.findChild<QTableWidget *>("tableWidget");
        auto expected = exampleRule();
        link.lostReplies = 2;
        answerRuleEditor([&](AddRuleForm &editor) { setRuleEditor(editor, expected); });
        form.findChild<QPushButton *>("pushButton")->click();
        QCOMPARE(table->rowCount(), 1);
        const int id = table->item(0, 0)->text().toInt();
        QVERIFY(id > 0);
        QCOMPARE(link.savedRules.size(), 1);
        QCOMPARE(link.savedRules.first().id_rule, id);
        QCOMPARE(link.sent.last().action, GET_RULE_COMMAND);
        QCOMPARE(link.sent.last().ruleId, id);

        table->setCurrentCell(0, 1);
        expected.port_dest = 443;
        link.lostReplies = 2;
        answerRuleEditor([&](AddRuleForm &editor) { setRuleEditor(editor, expected); });
        form.findChild<QPushButton *>("pushButton_2")->click();
        QCOMPARE(table->item(0, 0)->text().toInt(), id);
        QCOMPARE(table->item(0, 5)->text(), QString("443"));
        QCOMPARE(link.savedRules.first().dest_port, 443);
        QCOMPARE(link.sent.last().action, GET_RULE_COMMAND);
        std::unique_ptr<QList<Rule *>> edited(DbManager::getRulesFromDb());
        const auto row = std::find_if(edited->cbegin(), edited->cend(), [id](const Rule *r) { return r->id_rule == id; });
        const int savedPort = row == edited->cend() ? -1 : (*row)->port_dest;
        qDeleteAll(*edited);
        QCOMPARE(savedPort, 443);

        table->setCurrentCell(0, 1);
        link.lostReplies = 2;
        answerMessageBox();
        form.findChild<QPushButton *>("pushButton_3")->click();
        QCOMPARE(table->rowCount(), 0);
        QVERIFY(users.isEmpty());
        QVERIFY(link.savedRules.isEmpty());
        QCOMPARE(link.sent.last().action, GET_RULE_COMMAND);
        std::unique_ptr<QList<Rule *>> after(DbManager::getRulesFromDb());
        const bool persisted = std::any_of(after->cbegin(), after->cend(), [id](const Rule *r) { return r->id_rule == id; });
        qDeleteAll(*after);
        QVERIFY(!persisted);
    }

    void lookupAfterLostRepliesChecksTheRuleFieldsAsWellAsTheId() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter("ADS"));
        QVERIFY(copyDatabaseFixture());
        NetlinkFixture link;
        link.trackRules = true;
        Rule saved = exampleRule();
        saved.ip_dest = "0.0.0.0";
        QVERIFY(DbManager::addRules({&saved}, &link.manager()));
        Rule updated = saved;
        updated.ip_dest = "-";
        link.acknowledgement = false;
        link.lostReplies = 2;
        QVERIFY(!DbManager::updateInDb(&updated, &link.manager()));
        QCOMPARE(link.sent.last().action, GET_RULE_COMMAND);
        QCOMPARE(link.sent.last().ruleId, saved.id_rule);
        QCOMPARE(link.savedRules.first().dest_ip, 0u);
        QCOMPARE(link.savedRules.first().address_flags & ADS_RULE_ANY_DESTINATION, 0u);

        std::unique_ptr<QList<Rule *>> loaded(DbManager::getRulesFromDb());
        QString destination;
        for (const Rule *r : *loaded)
            if (r->id_rule == saved.id_rule)
                destination = r->ip_dest;
        qDeleteAll(*loaded);
        QCOMPARE(destination, QString("0.0.0.0"));
    }

    void failedEditAndDeleteKeepConfirmedRuleInBothStores() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter("ADS"));
        QVERIFY(copyDatabaseFixture());
        Rule saved = exampleRule();
        DbManager::addToDb(&saved);
        QList<Rule *> users{&saved}, automatic;
        NetlinkFixture link;
        link.acknowledgement = false;
        UnixSemaphore lock;
        RulesForm form(nullptr, &users, &automatic, &link.manager(), &lock);
        auto *table = form.findChild<QTableWidget *>("tableWidget");
        table->setCurrentCell(0, 1);
        const auto row = rowText(*table, 0);
        auto edited = saved;
        edited.port_dest = 443;
        answerRuleEditor([&](AddRuleForm &editor) { setRuleEditor(editor, edited); });
        form.findChild<QPushButton *>("pushButton_2")->click();
        QCOMPARE(rowText(*table, 0), row);
        answerMessageBox();
        form.findChild<QPushButton *>("pushButton_3")->click();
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
        MainWindow window(nullptr, &link.manager(), &receiver);
        QList<int> ids;
        for (const auto &command : link.sent)
            if (command.action == ADD_RULE_COMMAND && (command.ruleId == deny.id_rule || command.ruleId == allow.id_rule))
                ids << command.ruleId;
        QCOMPARE(ids, (QList<int>{deny.id_rule, allow.id_rule}));
    }

    void shippedFlowSamplesDescribeReproducibleDefaultWindows() {
        QDir shipped(QStringLiteral(KOHMAR_SOURCE_DIR "/ADS"));
        auto reference = SampleSom::loadFromFile(shipped.filePath("flow.samples"));
        QCOMPARE(reference.size(), 6);
        for (int profile = 0; profile < reference.size(); ++profile) {
            TemporaryWorkingDirectory directory;
            QVERIFY(directory.enter());
            QVERIFY(writeReceiverFiles(readFile(shipped.filePath("ads.settings"))));
            PacksReceiver receiver;
            PacksReceiverPacketFixture packet(receiver);
            receiver.setIsLearnFlow(true);
            for (int i = 0; i < receiver.getFlowPacksMaxCount(); ++i) {
                switch (profile) {
                case 0: packet.tcp(80, i == 0, i != 0); break;
                case 1: packet.datagram(512); break;
                case 2:
                    if (i % 2) packet.datagram(512);
                    else packet.tcp(80, i == 0, i != 0);
                    break;
                case 3: packet.icmpEcho(); break;
                case 4: packet.tcp(8000 + i, true, false); break;
                case 5: packet.datagram(52, ("10.0.0." + std::to_string(i + 1)).c_str()); break;
                }
            }
            auto samples = receiver.getFlowLearningSamplesFromQueue();
            QCOMPARE(samples.size(), 1);
            for (int j = 0; j < 8; ++j)
                QCOMPARE(samples.first()->getKoeff(j), reference[profile]->getKoeff(j));
            qDeleteAll(samples);
        }
        qDeleteAll(reference);
    }

    void shippedSomScoresNormalAndAnomalousExamplesOnOppositeSidesOfTheThreshold() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        std::srand(1729);
        QDir shipped(QStringLiteral(KOHMAR_SOURCE_DIR "/ADS"));
        QVERIFY(writeReceiverFiles(readFile(shipped.filePath("ads.settings"))));
        QVERIFY(writeFile("flow.samples", readFile(shipped.filePath("flow.samples"))));
        PacksReceiver receiver;
        auto samples = SampleSom::loadFromFile("flow.samples");
        auto *map = receiver.getSOM();
        for (auto *s : samples) {
            const int winner = map->recognize(s);
            const auto estimated = map->getNeuron(winner / map->getM(), winner % map->getM())->getAnomaly();
            QCOMPARE(estimated >= receiver.getFlowAnomalyLimit(), s->getAnomaly() >= receiver.getFlowAnomalyLimit());
        }
        qDeleteAll(samples);
    }

    void shippedSomScoresPreviouslyUnseenUdpWindowSizesByTheirDistance() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        std::srand(1729);
        const QDir shipped(QStringLiteral(KOHMAR_SOURCE_DIR "/ADS"));
        QVERIFY(writeReceiverFiles(readFile(shipped.filePath("ads.settings"))));
        QVERIFY(writeFile("flow.samples", readFile(shipped.filePath("flow.samples"))));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packets(receiver);
        QList<double> scores;
        for (const int wireLength : {512, 1500, 4000}) {
            for (int i = 0; i < receiver.getFlowPacksMaxCount(); ++i)
                packets.datagram(wireLength);
            AnomalyNodeFlow result{};
            QVERIFY(receiver.getFlowAnomalyFromQueue(&result));
            QCOMPARE(result.flow_size_average, double(wireLength));
            scores << result.anomaly;
        }
        QVERIFY(scores[0] < scores[1]);
        QVERIFY(scores[1] < receiver.getFlowAnomalyLimit());
        QVERIFY(scores[2] >= receiver.getFlowAnomalyLimit());
        QVERIFY(scores[2] <= 100.);
    }

    void settingsApplyToLiveModelsAndSurviveRestart() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        MainWindow window(nullptr, nullptr, &receiver);
        QTimer::singleShot(0, [] {
            auto *d = qobject_cast<AdsSettingsDialog *>(QApplication::activeModalWidget());
            if (!d) return;
            d->findChild<QSpinBox *>("spinBoxDepth")->setValue(5);
            d->findChild<QSpinBox *>("spinBoxTrainingIt")->setValue(35);
            d->findChild<QSpinBox *>("spinBoxModRadius")->setValue(2);
            d->findChild<QDoubleSpinBox *>("doubleSpinBoxAddCoeff")->setValue(.5);
            d->findChild<QDoubleSpinBox *>("doubleSpinBoxInitTrainCoeff")->setValue(.3);
            d->findChild<QDialogButtonBox *>("buttonBox")->button(QDialogButtonBox::Ok)->click();
        });
        QVERIFY(QMetaObject::invokeMethod(&window, "showSettings"));
        PacksReceiver restarted;
        for (auto *r : {&receiver, &restarted}) {
            QCOMPARE(r->getTcpDepth(), 5);
            const auto v = r->trainingParameters();
            QCOMPARE(v.somIterations, 35);
            QCOMPARE(v.somRadius, 2);
            QCOMPARE(v.somRate, .3);
            QCOMPARE(v.tcpFeedback, .5);
            PacksReceiverPacketFixture packets(*r);
            AnomalyNodeTCP node{};
            for (int i = 0; i < 5; ++i) {
                packets.tcp(80, false, true);
                QVERIFY(r->getTcpAnomalyFromQueue(&node));
            }
            QCOMPARE(node.states.size(), 5);
        }
    }

    void captureStartupFailureIsVisibleEvenIfItPredatesTheWindow() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        receiver.start();
        receiver.wait();
        MainWindow window(nullptr, nullptr, &receiver);
        bool shown = false;
        for (auto *label : window.statusBar()->findChildren<QLabel *>())
            shown |= label->text().contains("readerd.conf");
        QVERIFY(shown);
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
        answerMessageBox(QMessageBox::Ok, &message);
        form.findChild<QPushButton *>("pushButtonOk")->click();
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

    void settingsAcceptanceWritesValuesAndCancellationKeepsThem() {
        UnixSemaphore lock;
        int depth = 3, tcpLimit = 42, ports = TCP_DROP_SRC_PORT_ONLY;
        int flowLimit = 63, flowCount = 40;
        bool tcpRules = false, flowRules = true;
        AdsSettingsDialog dialog(nullptr, &lock, &depth, &tcpLimit, &tcpRules,
                                 &ports, &flowLimit, &flowRules, &flowCount);
        QVERIFY(dialog.findChild<QRadioButton *>("radioButtonBlockOut")->isChecked());
        QCOMPARE(dialog.findChild<QSpinBox *>("spinBoxDepth")->value(), 3);
        QCOMPARE(dialog.findChild<QSpinBox *>("spinBoxFlowAnomTh")->value(), 63);
        dialog.findChild<QSpinBox *>("spinBoxDepth")->setValue(5);
        dialog.findChild<QSpinBox *>("spinBoxAnomalyThr")->setValue(58);
        dialog.findChild<QSpinBox *>("spinBoxFlowAnomTh")->setValue(77);
        dialog.findChild<QSpinBox *>("spinBoxStreamSize")->setValue(65);
        dialog.findChild<QCheckBox *>("checkBoxTCPGenRule")->setChecked(true);
        dialog.findChild<QCheckBox *>("checkBoxGenRuleFlow")->setChecked(false);
        dialog.findChild<QRadioButton *>("radioButtonBlockInc")->click();
        dialog.findChild<QDialogButtonBox *>("buttonBox")->button(QDialogButtonBox::Ok)->click();
        QCOMPARE(dialog.result(), int(QDialog::Accepted));
        QCOMPARE(depth, 5);
        QCOMPARE(tcpLimit, 58);
        QCOMPARE(ports, TCP_DROP_DEST_PORT_ONLY);
        QCOMPARE(flowLimit, 77);
        QCOMPARE(flowCount, 65);
        QVERIFY(tcpRules);
        QVERIFY(!flowRules);

        AdsSettingsDialog cancelled(nullptr, &lock, &depth, &tcpLimit, &tcpRules,
                                    &ports, &flowLimit, &flowRules, &flowCount);
        cancelled.findChild<QSpinBox *>("spinBoxDepth")->setValue(6);
        cancelled.findChild<QDialogButtonBox *>("buttonBox")->button(QDialogButtonBox::Cancel)->click();
        QCOMPARE(cancelled.result(), int(QDialog::Rejected));
        QCOMPARE(depth, 5);
    }

    void databaseRoundTripsRulesInDescendingIdOrder() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter("ADS"));
        QVERIFY(copyDatabaseFixture());
        std::unique_ptr<QList<Rule *>> shipped(DbManager::getRulesFromDb());
        QVERIFY(!shipped->isEmpty());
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
        QCOMPARE(result->at(0)->id_rule, second.id_rule);
        QCOMPARE(result->at(0)->ip_src, QString("192.0.2.90"));
        QCOMPARE(result->at(1)->id_rule, first.id_rule);
        QCOMPARE(result->at(1)->ip_src, first.ip_src);
        QCOMPARE(result->at(1)->ip_dest, QString("-"));
        QCOMPARE(result->at(1)->in_out, 2u);
        QCOMPARE(result->at(1)->port_src, 53);
        QCOMPARE(result->at(1)->port_dest, -1);
        QCOMPARE(result->at(1)->proto, 2u);
        QCOMPARE(result->at(1)->action, unsigned(_ACCEPT));
        qDeleteAll(*result);

        DbManager::removeFromDb(second.id_rule);
        result.reset(DbManager::getRulesFromDb());
        QCOMPARE(result->first()->id_rule, first.id_rule);
        qDeleteAll(*result);
    }

    void databaseExpandsHostsAndFallsBackToStoredAddresses_data() {
        const QString source = "source.test", destination = "destination.test";
        const QString unresolved = "unresolved.test", unset = "-";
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
            endpoints.insert(rule->ip_src + " / " + rule->ip_dest, rule->id_rule);
        }
        qDeleteAll(*reloaded);
        QCOMPARE(endpoints.keys(), expected);
        QSet<int> ids;
        for (auto id : endpoints) ids.insert(id);
        QCOMPARE(ids.size(), expected.size());
        QVERIFY(ids.contains(saved.id_rule));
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
        MainWindow window(nullptr, &link.manager(), &receiver);
        QList<int> added, removed;
        for (const auto &command : link.sent) {
            if (command.action == ADD_RULE_COMMAND && command.source.startsWith("192.0.2."))
                added.append(command.ruleId);
            if (command.action == DELETE_RULE_COMMAND) removed.append(command.ruleId);
        }
        QCOMPARE(added, (QList<int>{ids["192.0.2.11"]}));
        QCOMPARE(removed, (QList<int>{ids["192.0.2.10"]}));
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
        QVERIFY(DbManager::addRules({&first, &second}, nullptr));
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

    void databaseReportsWriteFailuresAtOpenAndQueryStages() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter("ADS"));
        Rule rule = exampleRule();
        rule.id_rule = 7;

        QString message;
        answerMessageBox(QMessageBox::Ok, &message);
        DbManager::addToDb(&rule);
        QCOMPARE(message, QString("Error connecting to database!"));
        QCOMPARE(rule.id_rule, 7);
        answerMessageBox(QMessageBox::Ok, &message);
        DbManager::updateInDb(&rule);
        QCOMPARE(message, QString("Error connecting to database!"));
        answerMessageBox(QMessageBox::Ok, &message);
        DbManager::removeFromDb(rule.id_rule);
        QCOMPARE(message, QString("Error connecting to database"));

        QVERIFY(QDir().mkpath("../Common")); // SQLite creates an empty database here.
        answerMessageBox(QMessageBox::Ok, &message);
        DbManager::addToDb(&rule);
        QCOMPARE(message, QString("DB insert error!"));
        QCOMPARE(rule.id_rule, 7);
        answerMessageBox(QMessageBox::Ok, &message);
        DbManager::updateInDb(&rule);
        QCOMPARE(message, QString("Database update error!"));
        answerMessageBox(QMessageBox::Ok, &message);
        DbManager::removeFromDb(rule.id_rule);
        QCOMPARE(message, QString("Deletion error from database!"));
    }

    void netlinkSerializesCommandsAndDecodesDynamicRules() {
        NetlinkFixture fixture;
        Rule rule = exampleRule();
        rule.id_rule = 9;
        auto &link = fixture.manager();
        QVERIFY(link.sendRuleToKernel(&rule));
        QCOMPARE(fixture.sent.last().wireLength, unsigned(NLMSG_HDRLEN + GENL_HDRLEN + NLA_HDRLEN + 12 * 4));
        auto command = fixture.sent.last();
        QCOMPARE(command.action, ADD_RULE_COMMAND);
        QCOMPARE(command.ruleId, 9);
        QCOMPARE(command.source, rule.ip_src);
        QVERIFY(command.destination.isNull());
        QCOMPARE(command.destinationPort, -1);
        QCOMPARE(command.direction, 1u);
        QCOMPARE(command.protocol, 1u);
        QCOMPARE(command.verdict, unsigned(_DROP));
        link.updateRuleInKernel(&rule);
        QCOMPARE(fixture.sent.last().action, UPDATE_RULE_COMMAND);
        link.deleteRuleFromKernel(&rule);
        QCOMPARE(fixture.sent.last().action, DELETE_RULE_COMMAND);

        fixture.acknowledgement = false;
        QVERIFY(!link.sendCommand(Command{PAUSE_COMMAND}));
        fixture.acknowledgement = true;
        QVERIFY(link.sendCommand(Command{START_COMMAND}));

        fixture.dynamicRules = {{-2, 2, 0xc0000201, 53, 0xc6336402, -1, 2, _DROP}};
        QList<Rule *> rules;
        link.getDynamicRulesFromKernel(&rules);
        QCOMPARE(fixture.sent.last().action, GET_DYNAMIC_RULES_COMMAND);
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
        QCOMPARE(fixture.sent.last().source, QString("0.0.0.0"));
        QCOMPARE(fixture.sent.last().addressFlags, ADS_RULE_ANY_DESTINATION);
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
        QVERIFY(fixture.sent.isEmpty());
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
        for (const auto &command : fixture.sent)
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
        QCOMPARE(fixture.sent.size(), 2);
        QCOMPARE(fixture.sent.last().listOffset, unsigned(ADS_RULES_PER_PAGE));
    }

    void netlinkReturnsFailureWhenSendOrReplyFails() {
        NetlinkFixture fixture;
        fixture.failSend = true;
        QVERIFY(!fixture.manager().sendCommand(Command{PAUSE_COMMAND}));
        QVERIFY(fixture.sent.isEmpty());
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
        MainWindow window(nullptr, &fixture.manager(), &receiver);
        QVERIFY(!fixture.sent.isEmpty());
        QCOMPARE(fixture.sent.first().action, GET_DYNAMIC_RULES_COMMAND);
        QVERIFY(std::any_of(fixture.sent.cbegin(), fixture.sent.cend(), [&](const auto &command) {
            return command.action == ADD_RULE_COMMAND && command.ruleId == persisted.id_rule;
        }));
        window.findChild<QAction *>("rules")->trigger();
        auto *form = window.findChild<RulesForm *>();
        QVERIFY(form);
        auto *table = form->findChild<QTableWidget *>("tableWidget");
        QVERIFY(!table->findItems(QString::number(persisted.id_rule), Qt::MatchExactly).isEmpty());

        auto newRule = exampleRule();
        newRule.port_dest = 8443;
        answerRuleEditor([&](AddRuleForm &editor) { setRuleEditor(editor, newRule); });
        form->findChild<QPushButton *>("pushButton")->click();
        QCOMPARE(fixture.sent.last().action, ADD_RULE_COMMAND);
        QCOMPARE(fixture.sent.last().destinationPort, 8443);
    }

    void markingTcpAnomalyAsFalseAlarmRetrainsItsPredictor() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter("ADS"));
        auto settings = receiverSettings;
        settings.replace("tcp_anomaly_limit=40", "tcp_anomaly_limit=45");
        QVERIFY(writeReceiverFiles(settings));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packet(receiver);
        MainWindow window(nullptr, nullptr, &receiver);
        auto *anomalies = window.findChild<QTableWidget *>("tableWidgetTCPDetAnom");
        auto *falseAlarm = window.findChild<QPushButton *>("pushButtonFalseAlarm");
        QVERIFY(anomalies);
        QVERIFY(falseAlarm);

        packet.tcp(80, true, true, true, false, false, 1);
        packet.tcp(80, true, true, true, false, false, 2);
        QTRY_COMPARE(anomalies->rowCount(), 1);
        QCOMPARE(anomalies->item(0, 6)->text(), QString("33"));
        QCOMPARE(anomalies->item(0, 7)->text(), QString("1"));
        const double before = anomalies->item(0, 1)->text().toDouble();
        anomalies->setCurrentCell(0, 1);
        falseAlarm->click();
        QCOMPARE(anomalies->rowCount(), 0);

        // A separate connection uses the same HTTP predictor and packet states.
        packet.tcp(8080, true, true, true, false, false, 1);
        packet.tcp(8080, true, true, true, false, false, 2);
        AnomalyNodeTCP event;
        QVERIFY(receiver.getTcpAnomalyFromQueue(&event));
        QVERIFY(receiver.getTcpAnomalyFromQueue(&event));
        QCOMPARE(event.states, QByteArray("33"));
        QVERIFY(event.anomaly < before);
        QVERIFY(event.anomaly < receiver.getTcpAnomalyLimit());
        const double corrected = event.anomaly;
        PacksReceiver restarted;
        PacksReceiverPacketFixture replay(restarted);
        replay.tcp(8080, true, true, true, false, false, 1);
        replay.tcp(8080, true, true, true, false, false, 2);
        QVERIFY(restarted.getTcpAnomalyFromQueue(&event));
        QVERIFY(restarted.getTcpAnomalyFromQueue(&event));
        QCOMPARE(event.states, QByteArray("33"));
        QVERIFY(std::abs(event.anomaly - corrected) < 1e-10);
    }

    void falseAlarmRemovesOnlyItsOwnAutomaticRule_data() {
        QTest::addColumn<bool>("flow");
        QTest::newRow("PST") << false;
        QTest::newRow("SOM") << true;
    }

    void falseAlarmRemovesOnlyItsOwnAutomaticRule() {
        QFETCH(bool, flow);
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        auto settings = receiverSettings;
        settings.replace(flow ? "flow_generate_rules=false" : "tcp_generate_rules=false",
                         flow ? "flow_generate_rules=true" : "tcp_generate_rules=true");
        QVERIFY(writeReceiverFiles(settings));
        NetlinkFixture link;
        link.trackRules = true;
        link.dynamicRules.append({-10, 1, 0xcb007102, -1, 0, -1, 3, _DROP, ADS_RULE_ANY_DESTINATION});
        PacksReceiver receiver;
        PacksReceiverPacketFixture packets(receiver);
        MainWindow window(nullptr, &link.manager(), &receiver);
        auto *alerts = window.findChild<QTableWidget *>(flow ? "tableWidgetFlowDetAnom" : "tableWidgetTCPDetAnom");
        auto *generated = window.findChild<QTableWidget *>(flow ? "tableWidgetGroupRules" : "tableWidgetGenRules");
        auto *falseAlarm = window.findChild<QPushButton *>(flow ? "pushButtonFalseAlarmFlow" : "pushButtonFalseAlarm");
        link.lostReplies = 2;
        if (flow) {
            for (int i = 0; i < 20; ++i)
                packets.udp();
            window.findChild<AnomalyReaderFlow *>()->processPending();
        } else {
            packets.tcp(22, false, false);
            packets.tcp(22, false, false);
            window.findChild<AnomalyReaderTcp *>()->processPending();
        }
        QCOMPARE(alerts->rowCount(), 1);
        QTRY_COMPARE(generated->rowCount(), 1);
        QCOMPARE(link.dynamicRules.size(), 2);
        QCOMPARE(link.sent.last().action, GET_RULE_COMMAND);
        const auto generatedId = link.dynamicRules.last().id_rule;
        QCOMPARE(generatedId, -11);

        link.acknowledgement = false;
        alerts->setCurrentCell(0, 1);
        falseAlarm->click();
        QCOMPARE(alerts->rowCount(), 1);
        QCOMPARE(generated->rowCount(), 1);
        QVERIFY(window.statusBar()->currentMessage().contains("automatic rule"));

        link.acknowledgement = true;
        link.lostReplies = 2;
        falseAlarm->click();
        QCOMPARE(alerts->rowCount(), 0);
        QCOMPARE(generated->rowCount(), 0);
        QCOMPARE(link.dynamicRules.size(), 1);
        QCOMPARE(link.dynamicRules.first().id_rule, -10);
        QCOMPARE(link.sent.last().action, GET_RULE_COMMAND);
        QCOMPARE(link.sent.last().ruleId, generatedId);
    }

    void retransmittedHttpsHandshakeSegmentsDoNotAddPstStates() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QDir shipped(QStringLiteral(KOHMAR_SOURCE_DIR "/ADS"));
        for (const auto &file : shipped.entryList({"*.samples", "ads.settings"}, QDir::Files))
            QVERIFY(QFile::copy(shipped.filePath(file), file));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packets(receiver);
        for (int i = 0; i < 3; ++i)
            packets.tcp(443, true, false, true, false, false, 100);
        AnomalyNodeTCP event{};
        QVERIFY(receiver.getTcpAnomalyFromQueue(&event));
        QCOMPARE(event.states, QByteArray("1"));
        QVERIFY(event.anomaly < receiver.getTcpAnomalyLimit());
        QVERIFY(!receiver.getTcpAnomalyFromQueue(&event));
        for (int i = 0; i < 2; ++i)
            packets.tcp(443, true, true, false, false, false, 200);
        QVERIFY(receiver.getTcpAnomalyFromQueue(&event));
        QCOMPARE(event.states, QByteArray("13"));
        QVERIFY(!receiver.getTcpAnomalyFromQueue(&event));
        packets.tcp(443, false, true);
        QVERIFY(receiver.getTcpAnomalyFromQueue(&event));
        QCOMPARE(event.states, QByteArray("132"));
        packets.tcp(443, true, false, true, false, false, 101);
        QVERIFY(receiver.getTcpAnomalyFromQueue(&event));
        QCOMPARE(event.states, QByteArray("1"));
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
        QList<Rule *> automaticRules{new Rule(automatic)};
        UnixSemaphore lock;
        RulesForm form(nullptr, &users, &automaticRules, &fixture.manager(), &lock);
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
        QCOMPARE(dynamicTable->rowCount(), 1);
        QVERIFY(fixture.sent.isEmpty());
        answerMessageBox();
        remove->click();
        QCOMPARE(dynamicTable->rowCount(), 0);
        QVERIFY(automaticRules.isEmpty());
        QCOMPARE(fixture.sent.size(), 1);
        QCOMPARE(fixture.sent.first().action, DELETE_RULE_COMMAND);
        QCOMPARE(fixture.sent.first().ruleId, -13);
    }

    void rulesFormPersistsAddEditAndDeleteAndSendsMatchingCommands() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter("ADS"));
        QVERIFY(copyDatabaseFixture());
        NetlinkFixture fixture;
        QList<Rule *> users;
        QList<Rule *> automaticRules;
        UnixSemaphore lock;
        RulesForm form(nullptr, &users, &automaticRules, &fixture.manager(), &lock);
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
        QCOMPARE(users.size(), 1);
        const int createdId = users.first()->id_rule;
        QVERIFY(createdId > 0);
        QCOMPARE(table->rowCount(), 1);
        QCOMPARE(table->item(0, 5)->text(), QString("443"));
        QCOMPARE(fixture.sent.size(), 1);
        QCOMPARE(fixture.sent.first().action, ADD_RULE_COMMAND);

        table->setCurrentCell(0, 5);
        QTimer::singleShot(0, [] {
            if (auto *editor = qobject_cast<AddRuleForm *>(QApplication::activeModalWidget())) {
                editor->findChild<QSpinBox *>("spinBoxDstPort")->setValue(8443);
                editor->findChild<QPushButton *>("pushButtonOk")->click();
            }
        });
        form.findChild<QPushButton *>("pushButton_2")->click();
        QCOMPARE(table->item(0, 5)->text(), QString("8443"));
        QCOMPARE(fixture.sent.size(), 2);
        QCOMPARE(fixture.sent.at(1).action, UPDATE_RULE_COMMAND);
        QCOMPARE(fixture.sent.at(1).destinationPort, 8443);
        std::unique_ptr<QList<Rule *>> reloaded(DbManager::getRulesFromDb());
        QCOMPARE(reloaded->first()->id_rule, createdId);
        QCOMPARE(reloaded->first()->port_dest, 8443);
        qDeleteAll(*reloaded);

        table->setCurrentCell(0, 5);
        answerMessageBox();
        form.findChild<QPushButton *>("pushButton_3")->click();
        QCOMPARE(table->rowCount(), 0);
        QVERIFY(users.isEmpty());
        QCOMPARE(fixture.sent.size(), 3);
        QCOMPARE(fixture.sent.last().action, DELETE_RULE_COMMAND);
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
        UnixSemaphore lock;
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
        QList<Rule *> users, dynamic{&automatic};
        RulesForm first(nullptr, &users, &dynamic, &fixture.manager(), &lock);
        answerRuleEditor([&](AddRuleForm &editor) { setRuleEditor(editor, initial); });
        first.findChild<QPushButton *>("pushButton")->click();
        QCOMPARE(users.size(), 1);
        std::unique_ptr<Rule> stored(users.first());
        auto *table = first.findChild<QTableWidget *>("tableWidget");
        QCOMPARE(rowText(*table, 0), expected(initial, stored->id_rule));
        QCOMPARE(rowText(*first.findChild<QTableWidget *>("tableWidget_2"), 0), expected(initial, 3));

        RulesForm reloaded(nullptr, &users, &dynamic, &fixture.manager(), &lock);
        table = reloaded.findChild<QTableWidget *>("tableWidget");
        QCOMPARE(rowText(*table, 0), expected(initial, stored->id_rule));
        table->setCurrentCell(0, 5);
        answerRuleEditor([&](AddRuleForm &editor) { setRuleEditor(editor, modified); });
        reloaded.findChild<QPushButton *>("pushButton_2")->click();
        QCOMPARE(rowText(*table, 0), expected(modified, stored->id_rule));
        QCOMPARE(fixture.sent.size(), 2);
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
        UnixSemaphore lock;
        QList<Rule *> users{&first, &second}, dynamic;
        RulesForm form(nullptr, &users, &dynamic, &link.manager(), &lock);
        auto *table = form.findChild<QTableWidget *>("tableWidget");
        table->sortItems(2, Qt::AscendingOrder);
        table->setCurrentCell(0, 2);
        Rule edited = first;
        edited.ip_src = "192.0.2.99";
        edited.port_dest = 443;
        answerRuleEditor([&](AddRuleForm &editor) { setRuleEditor(editor, edited); });
        form.findChild<QPushButton *>("pushButton_2")->click();
        QCOMPARE(table->item(0, 0)->text().toInt(), second.id_rule);
        QCOMPARE(table->item(0, 5)->text().toInt(), 100);
        QCOMPARE(table->item(1, 0)->text().toInt(), first.id_rule);
        QCOMPARE(table->item(1, 5)->text().toInt(), 443);
    }

    void rulesFormCancelledActionsLeaveTheVisibleRuleAndKernelUnchanged() {
        NetlinkFixture fixture;
        UnixSemaphore lock;
        Rule rule = exampleRule();
        rule.id_rule = 4;
        QList<Rule *> users{&rule}, dynamic;
        RulesForm form(nullptr, &users, &dynamic, &fixture.manager(), &lock);
        auto *table = form.findChild<QTableWidget *>("tableWidget");
        const auto before = rowText(*table, 0);
        form.findChild<QPushButton *>("pushButton_2")->click();
        form.findChild<QPushButton *>("pushButton_3")->click();
        form.findChild<QPushButton *>("pushButton_6")->click();

        const auto cancel = [](AddRuleForm &editor) {
            editor.findChild<QPushButton *>("pushButtonCancel")->click();
        };
        answerRuleEditor(cancel);
        form.findChild<QPushButton *>("pushButton")->click();
        table->setCurrentCell(0, 5);
        answerRuleEditor(cancel);
        form.findChild<QPushButton *>("pushButton_2")->click();
        answerMessageBox(QMessageBox::Cancel);
        form.findChild<QPushButton *>("pushButton_3")->click();
        QCOMPARE(table->rowCount(), 1);
        QCOMPARE(rowText(*table, 0), before);
        QVERIFY(fixture.sent.isEmpty());
    }

    void editingToAnExistingRuleShowsADuplicateWarning() {
        NetlinkFixture fixture;
        UnixSemaphore lock;
        Rule first = exampleRule(), second = exampleRule();
        first.id_rule = 4;
        second.id_rule = 5;
        first.port_src = 8000;
        QList<Rule *> users{&first, &second}, dynamic;
        RulesForm form(nullptr, &users, &dynamic, &fixture.manager(), &lock);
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
        QCOMPARE(warning, QString("The rule already exists!"));
        QCOMPARE(rowText(*table, row), before);
        QVERIFY(fixture.sent.isEmpty());
    }

    void flowLearningDialogTransitionsBetweenStartStopAndEmptySave() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        std::srand(1729);
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        LearningFlowDialog dialog(nullptr, &receiver);
        auto *start = dialog.findChild<QPushButton *>("pushButton");
        auto *stop = dialog.findChild<QPushButton *>("pushButton_2");
        auto *save = dialog.findChild<QPushButton *>("pushButton_3");
        QVERIFY(start->isEnabled());
        QVERIFY(!stop->isEnabled());
        QVERIFY(!save->isEnabled());
        dialog.findChild<QSlider *>("horizontalSlider")->setValue(42);
        QCOMPARE(dialog.findChild<QLabel *>("label_5")->text(), QString("42"));
        start->click();
        QVERIFY(receiver.getIsLearnFlow());
        QVERIFY(!start->isEnabled());
        QVERIFY(stop->isEnabled());
        stop->click();
        QVERIFY(!receiver.getIsLearnFlow());
        QVERIFY(start->isEnabled());
        QVERIFY(save->isEnabled());
        QString text;
        answerMessageBox(QMessageBox::Ok, &text);
        save->click();
        QCOMPARE(text, QString("Null training set!"));
    }

    void tcpLearningDialogUsesSelectedProtocolAndConfirmsCancellation() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        std::srand(1729);
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        LearningTcpDialog dialog(nullptr, &receiver);
        auto *start = dialog.findChild<QPushButton *>("pushButton");
        auto *stop = dialog.findChild<QPushButton *>("pushButton_2");
        auto *close = dialog.findChild<QPushButton *>("pushButton_3");
        QVERIFY(!stop->isEnabled());
        dialog.findChild<QRadioButton *>("radioButton_3")->click();
        start->click();
        QVERIFY(receiver.getIsLearnTcp());
        QVERIFY(receiver.packCanLearned(22, 50000));
        QVERIFY(!receiver.packCanLearned(80, 50000));
        QVERIFY(!start->isEnabled());
        QVERIFY(stop->isEnabled());
        answerMessageBox(QMessageBox::Cancel);
        close->click();
        QVERIFY(receiver.getIsLearnTcp());
        answerMessageBox();
        close->click();
        QVERIFY(!receiver.getIsLearnTcp());
    }

    void flowLearningSavesDimensionAndMetricsInFileOrder() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        std::srand(1729);
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packet(receiver);
        receiver.setFlowPacksMaxCount(2);
        LearningFlowDialog dialog(nullptr, &receiver);
        dialog.findChild<QSlider *>("horizontalSlider")->setValue(42);
        dialog.findChild<QRadioButton *>("radioButton_5")->setChecked(true);
        dialog.findChild<QPushButton *>("pushButton")->click();
        packet.udp();
        packet.ipOnly(IPPROTO_ICMP);
        dialog.findChild<QPushButton *>("pushButton_2")->click();
        answerMessageBox();
        dialog.findChild<QPushButton *>("pushButton_3")->click();
        QCOMPARE(readFile("flow.samples"), QByteArray(
            "8\n\n42.000000\n24.000000\n1.000000\n50.000000\n0.000000\n"
            "0.000000\n50.000000\n2.000000\n0.000000\n\n"));
    }

    void tcpLearningAppendsRecordedStateToProtocolFile() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        std::srand(1729);
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packet(receiver);
        LearningTcpDialog dialog(nullptr, &receiver);
        dialog.findChild<QRadioButton *>("radioButton")->setChecked(true);
        dialog.findChild<QRadioButton *>("radioButton_6")->setChecked(true);
        dialog.findChild<QPushButton *>("pushButton")->click();
        packet.tcp(80, true, false);
        answerMessageBox();
        dialog.findChild<QPushButton *>("pushButton_2")->click();
        QVERIFY(!receiver.getIsLearnTcp());
        QCOMPARE(readFile("http.samples"), QByteArray("12121212\n21212121\n1\n"));
    }

    void tcpLearningKeepsThePreviousFileAndAllowsRetryAfterAWriteFailure() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packet(receiver);
        LearningTcpDialog dialog(nullptr, &receiver);
        dialog.findChild<QRadioButton *>("radioButton")->setChecked(true);
        dialog.findChild<QRadioButton *>("radioButton_5")->setChecked(true);
        const auto original = readFile("http.samples");
        dialog.findChild<QPushButton *>("pushButton")->click();
        for (int i = 0; i < 12; ++i)
            packet.tcp(80, false, true);

        rlimit previous{};
        QCOMPARE(getrlimit(RLIMIT_FSIZE, &previous), 0);
        const rlimit limited{1, previous.rlim_max};
        const auto previousHandler = std::signal(SIGXFSZ, SIG_IGN);
        const int limitedOk = setrlimit(RLIMIT_FSIZE, &limited);
        QString message;
        answerMessageBox(QMessageBox::Ok, &message);
        auto *save = dialog.findChild<QPushButton *>("pushButton_2");
        save->click();
        const int restored = setrlimit(RLIMIT_FSIZE, &previous);
        std::signal(SIGXFSZ, previousHandler);

        QCOMPARE(limitedOk, 0);
        QCOMPARE(restored, 0);
        QVERIFY(!message.isEmpty());
        QCOMPARE(readFile("http.samples"), original);
        QVERIFY(save->isEnabled());
        answerMessageBox();
        save->click();
        QCOMPARE(readFile("http.samples"), QByteArray("222222222222\n"));
    }

    void anomalyGraphPaintsThresholdAtCurrentLimit() {
        AnomalyTcpFrame frame(nullptr, 25);
        frame.resize(200, 100);
        frame.show();
        QCOMPARE(frame.grab().toImage().pixelColor(100, 75), QColor(Qt::red));
        frame.setLimit(60);
        frame.paintGraphic();
        QCOMPARE(frame.grab().toImage().pixelColor(100, 40), QColor(Qt::red));
        frame.clear();
        QCOMPARE(frame.grab().toImage().pixelColor(100, 40), QColor(Qt::red));
    }
};

QTEST_MAIN(AdsTest)
#include "test_ads.moc"
