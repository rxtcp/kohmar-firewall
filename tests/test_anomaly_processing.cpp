#include "ADS/anomaly_processing.h"
#include "ADS/automatic_rules.h"
#include "ADS/detector_training.h"
#include "netlink_fixture.h"
#include "receiver_files.h"
#include "receiver_packet_fixture.h"

#include <QtTest>
#include <QScopeGuard>

using CorrectionStatus = AnomalyProcessing::CorrectionStatus;

class AnomalyProcessingTest : public QObject {
    Q_OBJECT

  private slots:
    void settingsWaitForPacketProcessingAndApplyAtTheNextWindowBoundary() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        QVERIFY(writeFile("flow.samples", "8\n#window 20\n42 28 1 0 0 0 100 20 0\n"));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packets(receiver);
        DetectionSettings settings(receiver);
        auto requested = settings.values();
        requested.flowWindow = 40;
        requested.tcpDepth = 5;
        requested.tcpRules = true;
        for (int i = 0; i < 10; ++i)
            packets.udp();

        auto processing = PacksReceiverPacketFixture::holdProcessing(receiver);
        std::optional<bool> applied;
        QVERIFY(!settings.apply(requested, [&](bool result) { applied = result; }));
        QCOMPARE(settings.values().flowWindow, 20);
        QVERIFY(!applied);
        processing.unlock();
        QTRY_COMPARE(applied, std::optional{true});
        QCOMPARE(settings.values().flowWindow, 40);
        QCOMPARE(receiver.getTcpDepth(), 5);
        QCOMPARE(receiver.getFlowPacksMaxCount(), 40);

        AnomalyNodeFlow result{};
        for (int i = 0; i < 39; ++i)
            packets.udp();
        QVERIFY(!receiver.getFlowAnomalyFromQueue(&result));
        packets.udp();
        QVERIFY(receiver.getFlowAnomalyFromQueue(&result));
        QCOMPARE(result.packetCount, 40);
        QCOMPARE(result.anomaly, 42.);

        PacksReceiver restarted;
        DetectionSettings restored(restarted);
        QCOMPARE(restored.values().flowWindow, 40);
        QCOMPARE(restored.values().tcpDepth, 5);
        QVERIFY(restored.values().tcpRules);
    }

    void trainingSavesRecordedWindowsAndReloadsAtTheNextBoundary() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packets(receiver);
        FlowTraining training(receiver);
        training.start(42);
        for (int i = 0; i < 20; ++i)
            packets.udp();
        QVERIFY(!training.stop());
        QVERIFY(!training.save(false));

        const auto version = receiver.currentFlowModelVersion();
        packets.udp();
        reloadFlowModel(receiver);
        QVERIFY(receiver.currentFlowModelVersion() != version);
        AnomalyNodeFlow result{};
        for (int i = 0; i < 19; ++i)
            packets.udp();
        QVERIFY(!receiver.getFlowAnomalyFromQueue(&result));
        packets.udp();
        QVERIFY(receiver.getFlowAnomalyFromQueue(&result));
        QCOMPARE(result.packetCount, 20);
        QCOMPARE(result.anomaly, 42.);
        QCOMPARE(result.modelVersion, receiver.currentFlowModelVersion());
    }

    void configuredDetectorsConsumePreparedInputsAndPublishTheirScores() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        std::srand(1729);
        QVERIFY(writeReceiverFiles(receiverSettings));
        QList<QByteArray> contexts;
        QList<QByteArray> sequences;
        QList<int> predictors;
        QList<FlowFeatures> windows;
        PacksReceiver receiver(
            DetectorScorers{[&](const TcpSequence &input) {
                                const auto context = input.history.substr(0, input.contextLength);
                                const auto sequence = input.history.substr(input.contextLength);
                                contexts.append(QByteArray(context.data(), context.size()));
                                sequences.append(QByteArray(sequence.data(), sequence.size()));
                                predictors.append(input.predictor);
                                return 71.;
                            },
                            [&](const FlowFeatures &input) {
                                windows.append(input);
                                return FlowScore{83., 17};
                            }});
        PacksReceiverPacketFixture packets(receiver);
        AnomalyProcessing processing(receiver);
        packets.tcp(80, true, false);
        for (int i = 0; i < 3; ++i)
            packets.tcp(80, false, true);
        for (int i = 0; i < 15; ++i)
            packets.udp();
        QCOMPARE(sequences, (QList<QByteArray>{"1", "12", "122", "222"}));
        QCOMPARE(contexts.last(), QByteArray("1"));
        QCOMPARE(predictors, (QList<int>{1, 1, 1, 1}));
        QVERIFY(windows.isEmpty());
        packets.udp();
        QCOMPARE(windows.size(), 1);
        QCOMPARE(windows.first().dimension, 8);
        QCOMPARE(windows.first().values[4], 1.);
        QCOMPARE(windows.first().values[5], 80.);

        UnixSemaphore guard;
        const int threshold = 40;
        const bool generate = false;
        int tcpAlerts = 0;
        processing.processTcp({threshold, generate, guard}, TCP_DROP_ALL_PORTS, {}, [&](const auto &update) {
            ++tcpAlerts;
            QCOMPARE(update.alert.score, 71.);
            QCOMPARE(processing.history().tcp(update.alert.history.id)->result.anomaly, 71.);
        });
        QCOMPARE(tcpAlerts, 4);
        int flowAlerts = 0;
        processing.processFlow({threshold, generate, guard}, {}, [&](const auto &update) {
            ++flowAlerts;
            QCOMPARE(update.score, 83.);
            const auto *alert = processing.history().flow(update.history.id);
            QVERIFY(alert);
            QCOMPARE(alert->result.winner, 17);
            QCOMPARE(alert->result.flow_udp_count, 80.);
        });
        QCOMPARE(flowAlerts, 1);
    }

    void tcpReportsAllScoresAndStoresOnlyThresholdMatches() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        std::srand(1729);
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packets(receiver);
        NetlinkFixture link;
        link.trackRules = true;
        link.lostReplies = 2;
        QList<Rule *> rules;
        const auto cleanup = qScopeGuard([&] { qDeleteAll(rules); });
        int nextId = -1;
        AutomaticRules automaticRules(rules, &link.manager(), nextId);
        AnomalyProcessing processing(receiver, &automaticRules);
        packets.tcp(80, true, false);
        packets.tcp(22, false, false);

        UnixSemaphore guard;
        const int threshold = receiver.getTcpAnomalyLimit();
        const bool generate = true;
        QList<double> scores;
        QList<AnomalyProcessing::TcpAlertUpdate> updates;
        processing.processTcp(
            {threshold, generate, guard}, TCP_DROP_SRC_PORT_ONLY, [&](double score) { scores.append(score); },
            [&](const auto &update) { updates.append(update); });

        QCOMPARE(scores.size(), 2);
        QVERIFY(scores.first() < threshold);
        QVERIFY(scores.last() >= threshold);
        QCOMPARE(updates.size(), 1);
        const auto &update = updates.first().alert;
        const auto *alert = processing.history().tcp(update.history.id);
        QVERIFY(alert);
        QCOMPARE(alert->result.predictor, 4);
        QCOMPARE(alert->result.anomaly, scores.last());
        QTRY_COMPARE(rules.size(), 1);
        QCOMPARE(link.dynamicRules.size(), 1);
        QCOMPARE(link.dynamicRules.first().src_port, 22);
        QCOMPARE(link.dynamicRules.first().dest_port, -1);
        const auto sent = link.sentCommands();
        QCOMPARE(sent.size(), 3);
        QCOMPARE(sent.at(0).action, ADD_RULE_COMMAND);
        QCOMPARE(sent.at(1).action, ADD_RULE_COMMAND);
        QCOMPARE(sent.at(0).ruleId, sent.at(1).ruleId);
        QCOMPARE(sent.at(2).action, GET_RULE_COMMAND);
    }

    void correctionSavesOnceEvenWhenRuleRemovalMustBeRetried() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packets(receiver);
        NetlinkFixture link;
        link.trackRules = true;
        QList<Rule *> rules;
        const auto cleanup = qScopeGuard([&] { qDeleteAll(rules); });
        int nextId = -1;
        AutomaticRules automaticRules(rules, &link.manager(), nextId);
        AnomalyProcessing processing(receiver, &automaticRules);
        packets.tcp(22, false, false);

        UnixSemaphore guard;
        const bool generate = true;
        const int threshold = receiver.getTcpAnomalyLimit();
        AlertId id = AlertId::Invalid;
        processing.processTcp({threshold, generate, guard}, TCP_DROP_ALL_PORTS, {},
                              [&](const auto &update) { id = update.alert.history.id; });
        QVERIFY(id != AlertId::Invalid);
        QTRY_COMPARE(rules.size(), 1);
        QCOMPARE(link.dynamicRules.size(), 1);
        link.clearSentCommands();

        std::optional<CorrectionStatus> status;
        const auto finished = [&](const auto &result) { status = result.status; };
        QVERIFY(QDir().mkdir("ssh.feedback"));
        processing.correct(id, finished);
        QCOMPARE(status, std::optional{CorrectionStatus::SaveFailed});
        QVERIFY(!processing.history().tcp(id)->correctionSaved);
        QVERIFY(link.sentCommands().isEmpty());
        QCOMPARE(link.dynamicRules.size(), 1);
        QVERIFY(QDir().rmdir("ssh.feedback"));

        status.reset();
        link.acknowledgement = false;
        processing.correct(id, finished);
        QTRY_COMPARE(status, std::optional{CorrectionStatus::RuleRemovalPending});
        QVERIFY(processing.history().tcp(id)->correctionSaved);
        QCOMPARE(link.dynamicRules.size(), 1);
        const auto saved = readFile("ssh.feedback");
        QVERIFY(!saved.isEmpty());

        status.reset();
        link.acknowledgement = true;
        link.lostReplies = 2;
        processing.correct(id, finished);
        QTRY_COMPARE(status, std::optional{CorrectionStatus::Corrected});
        QVERIFY(!processing.history().tcp(id));
        QVERIFY(link.dynamicRules.isEmpty());
        QCOMPARE(readFile("ssh.feedback"), saved);
    }

    void flowReportsAllScoresAndWithdrawsRulesFromThePreviousModel() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        std::srand(1729);
        QVERIFY(writeReceiverFiles(receiverSettings));
        QVERIFY(writeFile("flow.samples", "9\n#window 20\n0 84 1 100 0 0 0 0 0 10\n"
                                          "85 84 1 100 0 0 0 0 0 1000\n"));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packets(receiver);
        NetlinkFixture link;
        link.trackRules = true;
        QList<Rule *> rules;
        const auto cleanup = qScopeGuard([&] { qDeleteAll(rules); });
        int nextId = -1;
        AutomaticRules automaticRules(rules, &link.manager(), nextId);
        AnomalyProcessing processing(receiver, &automaticRules);
        for (auto interval : {std::chrono::milliseconds(100), std::chrono::milliseconds(1)}) {
            for (int i = 0; i < receiver.getFlowPacksMaxCount(); ++i) {
                packets.icmpEcho();
                packets.advance(interval);
            }
        }

        UnixSemaphore guard;
        const int threshold = receiver.getFlowAnomalyLimit();
        const bool generate = true;
        QList<double> scores;
        QList<int> winners;
        QList<AnomalyProcessing::AlertUpdate> updates;
        processing.processFlow(
            {threshold, generate, guard},
            [&](double score, int winner) {
                scores.append(score);
                winners.append(winner);
            },
            [&](const auto &update) { updates.append(update); });

        QCOMPARE(scores.size(), 2);
        QVERIFY(scores.first() < threshold);
        QVERIFY(scores.last() >= threshold);
        QCOMPARE(updates.size(), 1);
        const auto &update = updates.first();
        const auto *alert = processing.history().flow(update.history.id);
        QVERIFY(alert);
        QCOMPARE(alert->result.modelVersion, receiver.currentFlowModelVersion());
        QCOMPARE(alert->result.winner, winners.last());
        QCOMPARE(alert->result.flow_icmp_count, 100.);
        QTRY_COMPARE(rules.size(), 1);
        QCOMPARE(link.dynamicRules.size(), 1);
        QCOMPARE(link.sentCommands().first().protocol, 3u);

        const QByteArray replacement("9\n#window 20\n0 28 1 0 0 0 100 20 0 1000\n");
        QVERIFY(writeFile("flow.samples", replacement));
        receiver.reloadFlowModel();
        QVERIFY(receiver.currentFlowModelVersion() != alert->result.modelVersion);
        std::optional<CorrectionStatus> status;
        processing.correct(update.history.id, [&](const auto &result) { status = result.status; });
        QTRY_COMPARE(status, std::optional{CorrectionStatus::PreviousFlowModel});
        QVERIFY(!processing.history().flow(update.history.id));
        QVERIFY(link.dynamicRules.isEmpty());
        QCOMPARE(readFile("flow.samples"), replacement);
    }
};

QTEST_GUILESS_MAIN(AnomalyProcessingTest)
#include "test_anomaly_processing.moc"
