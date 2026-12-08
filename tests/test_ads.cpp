#include "Runtime/adapters/capture_detection.h"
#include "SOM/som_sample_file.h"
#include "Runtime/compose.h"
#include "Runtime/compose_adapters.h"
#include "ADS/widgets/rules/addruleform.h"
#include "ADS/widgets/settings/ads_settings_dialog.h"
#include "ADS/widgets/alerts/alert_table.h"
#include "ADS/widgets/alerts/anomaly_frame.h"
#include "Detection/application/detector_training.h"
#include "ADS/widgets/training/learning_flow_dialog.h"
#include "ADS/widgets/training/learning_tcp_dialog.h"
#include "ADS/widgets/rules/rulesform.h"
#include "ADS/widgets/mainwindow.h"
#include "Policy/adapters/sqlite/dbmanager.h"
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

static_assert(!std::is_constructible_v<MainWindow, QWidget *, NetLinkManager *, std::nullptr_t>);
static_assert(!std::is_constructible_v<LearningFlowDialog, QWidget *, std::nullptr_t>);
static_assert(!std::is_constructible_v<LearningTcpDialog, QWidget *, std::nullptr_t>);
static_assert(!std::is_default_constructible_v<RulesForm>);
static_assert(!std::is_default_constructible_v<AdsSettingsDialog>);

class AdsTest : public QObject {
    Q_OBJECT

private slots:
    void shippedTcpModelDistinguishesCommonStatesAndRaisesAnAlertAtItsDefaultThreshold() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QDir shipped(QStringLiteral(KOHMAR_SOURCE_DIR "/ADS/assets"));
        for (const auto &file : shipped.entryList({"*.samples", "ads.settings"}, QDir::Files))
            QVERIFY(QFile::copy(shipped.filePath(file), file));
        PacketReceiver receiver;
        PacketReceiverFixture packets(receiver);
        const auto runtime = bindAdsApplication(receiver, nullptr);
        auto &application = *runtime;
        MainWindow window(nullptr, application);
        auto *alerts = window.findChild<QTableWidget *>("tableWidgetTCPDetAnom");
        packets.tcp(80, false, true);
        application.pollTcp();
        QCOMPARE(alerts->rowCount(), 0);
        // No TCP flags is an unobserved state in the shipped SSH sample.
        for (int i = 0; i < receiver.getTcpDepth(); ++i)
            packets.tcp(22, false, false);
        application.pollTcp();
        QVERIFY(alerts->rowCount() > 0);
    }

    void shippedSshModelAcceptsAnOrdinaryBidirectionalHandshake() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        const QDir shipped(QStringLiteral(KOHMAR_SOURCE_DIR "/ADS/assets"));
        for (const auto &name : shipped.entryList({"*.samples", "ads.settings"}, QDir::Files))
            QVERIFY(QFile::copy(shipped.filePath(name), name));
        PacketReceiver receiver;
        PacketReceiverFixture packets(receiver);
        packets.tcp(22, true, false, false, false, false, 100);
        packets.tcp(22, true, true, true, false, false, 500, "10.0.0.8", "192.168.64.3", 0, 101);
        packets.tcp(22, false, true, false, false, false, 101, "10.0.0.8", "192.168.64.3", 0, 501);
        TcpObservation result{};
        for (const QByteArray &states : {QByteArray("1"), QByteArray("13"), QByteArray("132")}) {
            QVERIFY(assignObservation(receiver.takeTcpObservation(), result));
            QCOMPARE(result.states, states);
            QVERIFY2(result.anomaly < receiver.getTcpAnomalyLimit(), qPrintable(QString::number(result.anomaly)));
        }
    }

    void windowShowsAlertsFromARegisteredDetector_data() {
        QTest::addColumn<bool>("supportsCorrection");
        QTest::newRow("score-and-alert") << false;
        QTest::newRow("feedback-and-revocation") << true;
    }

    void windowShowsAlertsFromARegisteredDetector() {
        QFETCH(bool, supportsCorrection);
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        NetlinkFixture link;
        link.trackRules = true;
        DetectorScorers scorers;
        QVERIFY(scorers.registerDetector(testDetector(supportsCorrection)));
        auto capture = std::make_unique<PacketReceiver>(std::move(scorers));
        auto &receiver = *capture;
        const auto runtime = composeAdsApplication(std::move(capture), link.takeManager());
        PacketReceiverFixture packets(receiver);
        auto &application = *runtime;
        MainWindow window(nullptr, application);
        packets.tcp(80, true, false);
        application.pollTcp();
        QVERIFY(application.alertHistory(fixtureDetector).empty());
        packets.tcp(80, false, true);
        application.pollTcp();
        const auto history = application.alertHistory(fixtureDetector);
        QCOMPARE(history.size(), std::size_t(1));
        auto *table = window.findChild<QTableWidget *>("registeredDetectorAlerts");
        QVERIFY(table);
        QCOMPARE(table->rowCount(), 1);
        QCOMPARE(table->item(0, 0)->text(), QString("42"));
        QCOMPARE(table->item(0, 1)->text(), QString("2"));
        QCOMPARE(alertIdAt(*table, 0), history.front().id);
        table->setCurrentCell(0, 0);
        auto *correct = window.findChild<QPushButton *>("correctRegisteredAlert");
        QVERIFY(correct);
        QCOMPARE(correct->isEnabled(), supportsCorrection);
        if (supportsCorrection) {
            QTRY_COMPARE(application.automaticPolicy().installedRules().size(), std::size_t(1));
            correct->setFocus();
            QTest::keyClick(correct, Qt::Key_Space);
            QTRY_COMPARE(table->rowCount(), 0);
            QVERIFY(application.alertHistory(fixtureDetector).empty());
            QVERIFY(link.dynamicRules.isEmpty());
            QCOMPARE(readFile("extension.feedback"), QByteArray("12\n"));
        }
    }

    void windowReadsAndCorrectsCapturedAlertsAndChangesPolicy() {
        using namespace runtime_client_fixture;
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        std::srand(1729);
        QVERIFY(writeInputs());
        CaptureDevice file;
        NetlinkFixture link;
        link.trackRules = true;
        const auto runtime = composeAdsApplication(createCapture(), link.takeManager());
        auto &application = *runtime;
        application.startCapture();
        MainWindow window(nullptr, application);
        application.startMonitoring();

        auto *alerts = window.findChild<QTableWidget *>("tableWidgetTCPDetAnom");
        QVERIFY(alerts);
        QTRY_COMPARE(alerts->rowCount(), 1);
        QCOMPARE(alerts->item(0, 1)->text(), QString::number(firstTcpScore));
        const auto history = application.alertHistory(DetectorId::Pst);
        QCOMPARE(history.size(), std::size_t(1));
        QCOMPARE(alertIdAt(*alerts, 0), history.front().id);
        QTRY_VERIFY(application.somMap().winner);
        const auto map = application.somMap();
        const int row = *map.winner / map.columns;
        const int column = *map.winner % map.columns;
        const auto cell = application.somCell(row, column);
        QVERIFY(cell);
        auto *som = window.findChild<QTableWidget *>("tableWidgetSOM");
        QVERIFY(som);
        QCOMPARE(som->rowCount(), map.rows);
        QCOMPARE(som->columnCount(), map.columns);
        QCOMPARE(som->item(row, column)->background().color(),
                 QColor::fromRgbF(1., 0., 0., cell->score / 100.));

        QTRY_COMPARE(application.automaticPolicy().installedRules().size(), std::size_t(1));
        alerts->setCurrentCell(0, 1);
        window.findChild<QPushButton *>("pushButtonFalseAlarm")->click();
        QTRY_COMPARE(alerts->rowCount(), 0);
        QVERIFY(application.alertHistory(DetectorId::Pst).empty());
        QVERIFY(!readFile("http.feedback").isEmpty());
        QVERIFY(link.dynamicRules.isEmpty());

        window.findChild<QAction *>("rules")->trigger();
        auto *rules = window.findChild<RulesForm *>();
        QVERIFY(rules);
        answerRuleEditor([](AddRuleForm &editor) { setRuleEditor(editor, toSqliteRow(manualRule)); });
        rules->findChild<QPushButton *>("addRuleButton")->click();
        QTRY_VERIFY(!rules->isOperationActive());
        auto *grid = rules->findChild<QTableWidget *>("savedRulesTable");
        QCOMPARE(grid->rowCount(), 1);
        QCOMPARE(grid->item(0, 2)->text(), QString("203.0.113.9"));
        QCOMPARE(grid->item(0, 5)->text(), QString("443"));
        QCOMPARE(link.savedRules.size(), 1);
        QCOMPARE(link.savedRules.first().dest_port, 443);
        const auto saved = application.policyOperations().readSaved(false);
        QVERIFY(saved.desired);
        QCOMPARE(saved.desired->rules().front().match, manualRule.match);
    }

    void falseFlowAlarmPersistsNormalLabelAndLowersTheLiveScore() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        QVERIFY(writeFile("flow.samples", "8\n75 28 1 0 0 0 100 20 0\n"));
        std::srand(1729);
        PacketReceiver receiver;
        PacketReceiverFixture packets(receiver);
        const auto runtime = bindAdsApplication(receiver, nullptr);
        auto &application = *runtime;
        MainWindow window(nullptr, application);
        auto *alerts = window.findChild<QTableWidget *>("tableWidgetFlowDetAnom");
        auto sendWindow = [&] {
            for (int i = 0; i < 20; ++i) packets.udp();
            application.pollFlow();
        };
        sendWindow();
        QCOMPARE(alerts->rowCount(), 1);
        const double previous = alerts->item(0, 1)->text().toDouble();
        alerts->setCurrentCell(0, 1);
        window.findChild<QPushButton *>("pushButtonFalseAlarmFlow")->click();
        QTRY_COMPARE(alerts->rowCount(), 0);
        int windowSize = 0;
        const auto stored = loadSomSamples("flow.samples", nullptr, &windowSize);
        QCOMPARE(windowSize, 20);
        QCOMPARE(stored.size(), 2);
        QCOMPARE(stored.first().getAnomaly(), 75.);
        QCOMPARE(stored.last().getAnomaly(), 0.);
        sendWindow();
        QVERIFY(alerts->rowCount() == 0 || alerts->item(0, 1)->text().toDouble() < previous);
        PacketReceiver restarted;
        PacketReceiverFixture replay(restarted);
        for (int i = 0; i < 20; ++i) {
            packets.udp();
            replay.udp();
        }
        FlowObservation live{}, fromDisk{};
        QVERIFY(assignObservation(receiver.takeFlowObservation(), live));
        QVERIFY(assignObservation(restarted.takeFlowObservation(), fromDisk));
        QCOMPARE(live.anomaly, 0.);
        QCOMPARE(fromDisk.anomaly, live.anomaly);
    }

    void shippedFlowSamplesDescribeReproducibleDefaultWindows() {
        QDir shipped(QStringLiteral(KOHMAR_SOURCE_DIR "/ADS/assets"));
        auto reference = loadSomSamples(shipped.filePath("flow.samples"));
        QCOMPARE(reference.size(), 8);
        for (int profile = 0; profile < reference.size(); ++profile) {
            TemporaryWorkingDirectory directory;
            QVERIFY(directory.enter());
            QVERIFY(writeReceiverFiles(readFile(shipped.filePath("ads.settings"))));
            QVERIFY(writeFile("flow.samples", readFile(shipped.filePath("flow.samples"))));
            PacketReceiver receiver;
            PacketReceiverFixture packet(receiver);
            receiver.setIsLearnFlow(true);
            const int count = profile == 7 ? 1 : receiver.flowWindowPacketLimit();
            for (int i = 0; i < count; ++i) {
                switch (profile) {
                case 0: packet.tcp(80, i == 0, i != 0); break;
                case 1: packet.datagram(512); break;
                case 2:
                    if (i % 2) packet.datagram(512);
                    else packet.tcp(80, i == 0, i != 0);
                    break;
                case 3:
                case 4: packet.icmpEcho(); break;
                case 5: packet.tcp(8000 + i, true, false); break;
                case 6: packet.datagram(52, ("10.0.0." + std::to_string(i + 1)).c_str()); break;
                case 7: packet.datagram(512); break;
                }
                packet.advance(std::chrono::milliseconds(profile == 3 ? 100 : 1));
            }
            if (profile == 7) {
                packet.advance(std::chrono::seconds(2));
                packet.datagram(512);
            }
            auto samples = receiver.getFlowLearningSamplesFromQueue();
            QCOMPARE(samples.size(), 1);
            QCOMPARE(samples.first().getDimension(), 9);
            for (int j = 0; j < 9; ++j)
                QVERIFY(std::abs(samples.first().coefficient(j) - reference[profile].coefficient(j)) < 1e-9);
        }
    }

    void shippedSomAcceptsATypicalIsolatedUdpDatagram() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        const QDir shipped(QStringLiteral(KOHMAR_SOURCE_DIR "/ADS/assets"));
        QVERIFY(writeReceiverFiles(readFile(shipped.filePath("ads.settings"))));
        QVERIFY(writeFile("flow.samples", readFile(shipped.filePath("flow.samples"))));
        PacketReceiver receiver;
        PacketReceiverFixture packets(receiver);
        packets.datagram(640);
        packets.advance(std::chrono::seconds(3));
        packets.datagram(640);
        FlowObservation result{};
        QVERIFY(assignObservation(receiver.takeFlowObservation(), result));
        QCOMPARE(result.packetsPerSecond, .5);
        QVERIFY(result.anomaly < receiver.getFlowAnomalyLimit());
    }

    void shippedSomScoresNormalAndAnomalousExamplesOnOppositeSidesOfTheThreshold() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        std::srand(1729);
        QDir shipped(QStringLiteral(KOHMAR_SOURCE_DIR "/ADS/assets"));
        QVERIFY(writeReceiverFiles(readFile(shipped.filePath("ads.settings"))));
        QVERIFY(writeFile("flow.samples", readFile(shipped.filePath("flow.samples"))));
        PacketReceiver receiver;
        auto samples = loadSomSamples("flow.samples");
        const auto map = receiver.flowModel();
        for (const auto &s : samples) {
            const auto match = map->recognize(s);
            QVERIFY(match);
            const int winner = match->index;
            const auto estimated = map->cell(winner / map->getM(), winner % map->getM())->getAnomaly();
            QCOMPARE(estimated >= receiver.getFlowAnomalyLimit(),
                     s.getAnomaly() >= receiver.getFlowAnomalyLimit());
        }
    }

    void shippedSomSeparatesHeldOutNormalAndLargeUdpWindows() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        std::srand(1729);
        const QDir shipped(QStringLiteral(KOHMAR_SOURCE_DIR "/ADS/assets"));
        QVERIFY(writeReceiverFiles(readFile(shipped.filePath("ads.settings"))));
        QVERIFY(writeFile("flow.samples", readFile(shipped.filePath("flow.samples"))));
        PacketReceiver receiver;
        PacketReceiverFixture packets(receiver);
        int falseAlarms = 0, missed = 0;
        double previousScore = 0.;
        for (const int wireLength : {640, 900, 1500, 3500, 4000, 5500}) {
            for (int i = 0; i < receiver.flowWindowPacketLimit(); ++i) {
                packets.datagram(wireLength);
                packets.advance(std::chrono::milliseconds(1));
            }
            FlowObservation result{};
            QVERIFY(assignObservation(receiver.takeFlowObservation(), result));
            QCOMPARE(result.flow_size_average, double(wireLength));
            const bool anomalous = wireLength > 2000;
            const bool alarm = result.anomaly >= receiver.getFlowAnomalyLimit();
            falseAlarms += alarm && !anomalous;
            missed += anomalous && !alarm;
            QVERIFY(result.anomaly >= previousScore && result.anomaly <= 100.);
            previousScore = result.anomaly;
        }
        QCOMPARE(falseAlarms, 0);
        QCOMPARE(missed, 0);
    }

    void windowShowsSomSnapshotAndCellDetailsAfterModelReplacement() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        std::srand(1729);
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacketReceiver receiver;
        PacketReceiverFixture packets(receiver);
        const auto runtime = bindAdsApplication(receiver, nullptr);
        auto &application = *runtime;
        MainWindow window(nullptr, application);
        auto *table = window.findChild<QTableWidget *>("tableWidgetSOM");
        QVERIFY(table);
        for (int i = 0; i < receiver.flowWindowPacketLimit(); ++i)
            packets.udp();
        application.pollFlow();
        const auto initial = application.somMap();
        QCOMPARE(initial.version, receiver.currentFlowModelVersion());
        QVERIFY(initial.winner);
        QCOMPARE(table->rowCount(), initial.rows);
        QCOMPARE(table->columnCount(), initial.columns);
        const auto initialCell = application.somCell(0, 0);
        QVERIFY(initialCell);
        QCOMPARE(initialCell->weights.size(), std::size_t(8));

        QVERIFY(writeFile("flow.samples", "9\n#window 20\n0 28 1 0 0 0 100 20 0 10\n"));
        QTimer::singleShot(0, [] {
            auto *dialog = qobject_cast<AdsSettingsDialog *>(QApplication::activeModalWidget());
            if (!dialog)
                return;
            dialog->findChild<QSpinBox *>("spinBoxTrainingIt")->setValue(35);
            dialog->findChild<QDialogButtonBox *>("buttonBox")->button(QDialogButtonBox::Ok)->click();
        });
        QVERIFY(applySettingsAndWait(window));

        const auto current = application.somMap();
        QVERIFY(current.version != initial.version);
        QCOMPARE(current.version, receiver.currentFlowModelVersion());
        QVERIFY(!current.winner);
        QCOMPARE(table->rowCount(), current.rows);
        QCOMPARE(table->columnCount(), current.columns);
        const auto cell = application.somCell(0, 0);
        QVERIFY(cell);
        QCOMPARE(cell->version, current.version);
        QCOMPARE(cell->weights.size(), std::size_t(9));
        QCOMPARE(cell->score, current.cells.front());
        QVERIFY(!application.somCell(-1, 0));
        QCOMPARE(table->item(0, 0)->background().color(), QColor::fromRgbF(1., 0., 0., cell->score / 100.));
        QCOMPARE(table->item(0, 0)->text(), QString());

        QString detail;
        QTimer dismiss;
        dismiss.setSingleShot(true);
        connect(&dismiss, &QTimer::timeout, &window, [&] {
            if (auto *message = qobject_cast<QMessageBox *>(QApplication::activeModalWidget())) {
                detail = message->text();
                message->accept();
            }
        });
        dismiss.start();
        QVERIFY(QMetaObject::invokeMethod(&window, "on_tableWidgetSOM_cellClicked", Q_ARG(int, 0),
                                          Q_ARG(int, 0)));
        QVERIFY(detail.startsWith("Anomaly : " + QString::number(cell->score)));
        QVERIFY(detail.contains("Vector blurred: "));
    }

    void somStatusRecoversAfterReplacingAnInvalidSampleFile() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        QVERIFY(writeFile("flow.samples", "invalid dimension"));
        PacketReceiver receiver;
        const auto runtime = bindAdsApplication(receiver, nullptr);
        auto &application = *runtime;
        MainWindow window(nullptr, application);
        const auto labels = window.statusBar()->findChildren<QLabel *>();
        const auto error = std::find_if(labels.cbegin(), labels.cend(), [](const QLabel *label) {
            return label->text().contains("Invalid training dimension");
        });
        QVERIFY(error != labels.cend());
        QVERIFY(writeFile("flow.samples", "8\n25 28 1 0 0 0 100 20 0\n"));
        QTimer::singleShot(0, [] {
            auto *dialog = qobject_cast<AdsSettingsDialog *>(QApplication::activeModalWidget());
            if (!dialog) return;
            dialog->findChild<QSpinBox *>("spinBoxTrainingIt")->setValue(35);
            dialog->findChild<QDialogButtonBox *>("buttonBox")->button(QDialogButtonBox::Ok)->click();
        });
        QVERIFY(applySettingsAndWait(window));
        QVERIFY(receiver.flowModelError().isEmpty());
        QVERIFY((*error)->text().isEmpty());
    }

    void captureStartupFailureIsVisibleEvenIfItPredatesTheWindow() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacketReceiver receiver;
        receiver.start();
        receiver.wait();
        const auto runtime = bindAdsApplication(receiver, nullptr);
        auto &application = *runtime;
        MainWindow window(nullptr, application);
        bool shown = false;
        for (auto *label : window.statusBar()->findChildren<QLabel *>())
            shown |= label->text().contains("readerd.conf");
        QVERIFY(shown);
    }

    void markingTcpAnomalyAsFalseAlarmRetrainsItsPredictor() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter("ADS"));
        auto settings = receiverSettings;
        settings.replace("tcp_anomaly_limit=40", "tcp_anomaly_limit=45");
        QVERIFY(writeReceiverFiles(settings));
        PacketReceiver receiver;
        PacketReceiverFixture packet(receiver);
        const auto runtime = bindAdsApplication(receiver, nullptr);
        auto &application = *runtime;
        MainWindow window(nullptr, application);
        auto *anomalies = window.findChild<QTableWidget *>("tableWidgetTCPDetAnom");
        auto *falseAlarm = window.findChild<QPushButton *>("pushButtonFalseAlarm");
        QVERIFY(anomalies);
        QVERIFY(falseAlarm);

        packet.tcp(80, true, true, true, false, false, 1);
        packet.tcp(80, true, true, true, false, false, 2);
        application.pollTcp();
        QCOMPARE(anomalies->rowCount(), 2);
        QCOMPARE(anomalies->columnCount(), 6);
        const double before = anomalies->item(1, 1)->text().toDouble();
        anomalies->setCurrentCell(1, 1);
        falseAlarm->click();
        QTRY_COMPARE(anomalies->rowCount(), 1);

        // A separate connection uses the same HTTP predictor and packet states.
        packet.tcp(8080, true, true, true, false, false, 1);
        packet.tcp(8080, true, true, true, false, false, 2);
        TcpObservation event;
        QVERIFY(assignObservation(receiver.takeTcpObservation(), event));
        QVERIFY(assignObservation(receiver.takeTcpObservation(), event));
        QCOMPARE(event.states, QByteArray("33"));
        QVERIFY(event.anomaly < before);
        QVERIFY(event.anomaly < receiver.getTcpAnomalyLimit());
        const double corrected = event.anomaly;
        PacketReceiver restarted;
        PacketReceiverFixture replay(restarted);
        replay.tcp(8080, true, true, true, false, false, 1);
        replay.tcp(8080, true, true, true, false, false, 2);
        QVERIFY(assignObservation(restarted.takeTcpObservation(), event));
        QVERIFY(assignObservation(restarted.takeTcpObservation(), event));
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
        PacketReceiver receiver;
        PacketReceiverFixture packets(receiver);
        const auto runtime = bindAdsApplication(receiver, &link.manager());
        auto &application = *runtime;
        MainWindow window(nullptr, application);
        auto *alerts = window.findChild<QTableWidget *>(flow ? "tableWidgetFlowDetAnom" : "tableWidgetTCPDetAnom");
        auto *generated = window.findChild<QTableWidget *>(flow ? "tableWidgetGroupRules" : "tableWidgetGenRules");
        auto *falseAlarm = window.findChild<QPushButton *>(flow ? "pushButtonFalseAlarmFlow" : "pushButtonFalseAlarm");
        link.lostReplies = 2;
        if (flow) {
            for (int i = 0; i < 20; ++i)
                packets.udp();
            application.pollFlow();
        } else {
            packets.tcp(22, false, false);
            application.pollTcp();
        }
        QCOMPARE(alerts->rowCount(), 1);
        QTRY_COMPARE(generated->rowCount(), 1);
        QCOMPARE(link.dynamicRules.size(), 2);
        QCOMPARE(link.sentCommands().last().action, GET_RULE_COMMAND);
        const auto generatedId = link.dynamicRules.last().id_rule;
        QCOMPARE(generatedId, -11);

        const QString correctionPath = flow ? "flow.samples" : "ssh.feedback";
        const auto beforeCorrection = readFile(correctionPath);
        link.acknowledgement = false;
        alerts->setCurrentCell(0, 1);
        falseAlarm->click();
        QCOMPARE(alerts->rowCount(), 1);
        QCOMPARE(generated->rowCount(), 1);
        QTRY_VERIFY(window.statusBar()->currentMessage().contains("automatic rule"));
        const auto savedCorrection = readFile(correctionPath);
        QVERIFY(!savedCorrection.isEmpty());
        QVERIFY(savedCorrection != beforeCorrection);

        link.acknowledgement = true;
        link.lostReplies = 2;
        link.waitForRuleDeletionReply = true;
        falseAlarm->click();
        QVERIFY(link.awaitingReply.tryAcquire(1, 1000));
        bool eventProcessed = false;
        QTimer::singleShot(0, &window, [&eventProcessed] { eventProcessed = true; });
        QTRY_VERIFY(eventProcessed);
        QCOMPARE(alerts->rowCount(), 1);
        link.continueReply.release();
        QTRY_COMPARE(alerts->rowCount(), 0);
        QCOMPARE(generated->rowCount(), 0);
        QCOMPARE(link.dynamicRules.size(), 1);
        QCOMPARE(link.dynamicRules.first().id_rule, -10);
        QCOMPARE(link.sentCommands().last().action, GET_RULE_COMMAND);
        QCOMPARE(link.sentCommands().last().ruleId, generatedId);
        QCOMPARE(readFile(correctionPath), savedCorrection);
    }

    void failedFalseAlarmWriteKeepsTheAlertAndItsAutomaticRule() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        auto settings = receiverSettings;
        settings.replace("tcp_generate_rules=false", "tcp_generate_rules=true");
        QVERIFY(writeReceiverFiles(settings));
        QVERIFY(QDir().mkdir("ssh.feedback"));
        NetlinkFixture link;
        link.trackRules = true;
        PacketReceiver receiver;
        PacketReceiverFixture packet(receiver);
        const auto runtime = bindAdsApplication(receiver, &link.manager());
        auto &application = *runtime;
        MainWindow window(nullptr, application);
        auto *alerts = window.findChild<QTableWidget *>("tableWidgetTCPDetAnom");
        packet.tcp(22, false, false);
        application.pollTcp();
        QCOMPARE(alerts->rowCount(), 1);
        QTRY_COMPARE(window.findChild<QTableWidget *>("tableWidgetGenRules")->rowCount(), 1);
        alerts->setCurrentCell(0, 1);
        window.findChild<QPushButton *>("pushButtonFalseAlarm")->click();
        QCOMPARE(alerts->rowCount(), 1);
        QCOMPARE(link.dynamicRules.size(), 1);
        QTRY_VERIFY(window.statusBar()->currentMessage().contains("Could not save"));
    }

    void alertFromAnEarlierSomCanWithdrawItsRuleWithoutEditingTheNewSampleFile() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        auto settings = receiverSettings;
        settings.replace("flow_generate_rules=false", "flow_generate_rules=true");
        QVERIFY(writeReceiverFiles(settings));
        QVERIFY(writeFile("flow.samples", "8\n75 28 1 0 0 0 100 20 0\n"));
        NetlinkFixture link;
        link.trackRules = true;
        PacketReceiver receiver;
        PacketReceiverFixture packet(receiver);
        const auto runtime = bindAdsApplication(receiver, &link.manager());
        auto &application = *runtime;
        MainWindow window(nullptr, application);
        auto *alerts = window.findChild<QTableWidget *>("tableWidgetFlowDetAnom");
        for (int i = 0; i < 20; ++i)
            packet.udp();
        application.pollFlow();
        QCOMPARE(alerts->rowCount(), 1);
        QTRY_COMPARE(window.findChild<QTableWidget *>("tableWidgetGroupRules")->rowCount(), 1);
        const QByteArray replacement("9\n#window 30\n0 28 1 0 0 0 100 30 0 1000\n");
        QVERIFY(writeFile("flow.samples", replacement));
        receiver.reloadFlowModel();
        alerts->setCurrentCell(0, 1);
        window.findChild<QPushButton *>("pushButtonFalseAlarmFlow")->click();
        QTRY_COMPARE(alerts->rowCount(), 0);
        QVERIFY(link.dynamicRules.isEmpty());
        QCOMPARE(readFile("flow.samples"), replacement);
        QVERIFY(window.statusBar()->currentMessage().contains("previous flow model"));
    }

    void retransmittedHttpsHandshakeSegmentsDoNotAddPstStates() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QDir shipped(QStringLiteral(KOHMAR_SOURCE_DIR "/ADS/assets"));
        for (const auto &file : shipped.entryList({"*.samples", "ads.settings"}, QDir::Files))
            QVERIFY(QFile::copy(shipped.filePath(file), file));
        PacketReceiver receiver;
        PacketReceiverFixture packets(receiver);
        for (int i = 0; i < 3; ++i)
            packets.tcp(443, true, false, true, false, false, 100);
        TcpObservation event{};
        QVERIFY(assignObservation(receiver.takeTcpObservation(), event));
        QCOMPARE(event.states, QByteArray("1"));
        QVERIFY(event.anomaly < receiver.getTcpAnomalyLimit());
        QVERIFY(!assignObservation(receiver.takeTcpObservation(), event));
        for (int i = 0; i < 2; ++i)
            packets.tcp(443, true, true, false, false, false, 200);
        QVERIFY(assignObservation(receiver.takeTcpObservation(), event));
        QCOMPARE(event.states, QByteArray("13"));
        QVERIFY(!assignObservation(receiver.takeTcpObservation(), event));
        packets.tcp(443, false, true);
        QVERIFY(assignObservation(receiver.takeTcpObservation(), event));
        QCOMPARE(event.states, QByteArray("132"));
        packets.tcp(443, true, false, true, false, false, 101);
        QVERIFY(assignObservation(receiver.takeTcpObservation(), event));
        QCOMPARE(event.states, QByteArray("1"));
    }

    void anomalyGraphPaintsThresholdAtCurrentLimit() {
        AnomalyTcpFrame frame(nullptr, 25);
        frame.resize(200, 100);
        frame.show();
        QCOMPARE(frame.grab().toImage().pixelColor(100, 71), QColor(Qt::red));
        frame.setLimit(60);
        frame.paintGraphic();
        QCOMPARE(frame.grab().toImage().pixelColor(100, 40), QColor(Qt::red));
        frame.clear();
        QCOMPARE(frame.grab().toImage().pixelColor(100, 40), QColor(Qt::red));
        frame.setLimit(100);
        QCOMPARE(frame.grab().toImage().pixelColor(100, 4), QColor(Qt::red));
        QCOMPARE(frame.grab().toImage().pixelColor(100, 0), QColor(Qt::black));
    }
};

QTEST_MAIN(AdsTest)
#include "test_ads.moc"
