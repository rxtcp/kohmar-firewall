#include "Detection/domain/reaction_target.h"
#include "Runtime/adapters/capture_detection.h"
#include "Detection/application/anomaly_processing.h"
#include "Application/alert_reactions.h"
#include "Runtime/compose.h"
#include "Runtime/compose_adapters.h"
#include "Policy/application/automatic_rules.h"
#include "Detection/application/detector_training.h"
#include "Policy/adapters/netlink/netlink_policy_kernel.h"
#include "netlink_fixture.h"
#include "registered_detector_fixture.h"
#include "receiver_files.h"
#include "receiver_packet_fixture.h"

#include <QtTest>
#include <QFileInfo>
#include <QLockFile>
#include <QSemaphore>
#include <algorithm>
#include <cmath>
#include <future>
#include <thread>

using CorrectionStatus = AlertCorrectionStatus;

class AnomalyProcessingTest : public QObject {
    Q_OBJECT

  private slots:
    void twoAlertsWithTheSameTargetShareOneAutomaticRule() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        NetlinkFixture link;
        link.trackRules = true;
        DetectorScorers scorers;
        QVERIFY(scorers.registerDetector(testDetector(true)));
        auto capture = std::make_unique<PacketReceiver>(std::move(scorers));
        auto &receiver = *capture;
        const auto runtime = composeAdsApplication(std::move(capture), link.takeManager());
        PacketReceiverFixture packets(receiver);
        auto &application = *runtime;
        packets.tcp(80, true, false);
        packets.tcp(80, false, true);
        packets.tcp(80, false, true);
        application.pollTcp();
        const auto alerts = application.alertHistory(fixtureDetector);
        QCOMPARE(alerts.size(), std::size_t(2));
        QVERIFY(alerts.front().id != alerts.back().id);
        QTRY_COMPARE(application.automaticPolicy().installedRules().size(), std::size_t(1));
        QCOMPARE(link.dynamicRules.size(), 1);
        const auto commands = link.sentCommands();
        QCOMPARE(std::count_if(commands.begin(), commands.end(),
                               [](const auto &command) { return command.action == ADD_RULE_COMMAND; }),
                 1);

        std::optional<CorrectionStatus> status;
        application.correct(alerts.front().id, [&](const auto &result) { status = result.status; });
        QTRY_COMPARE(status, std::optional{CorrectionStatus::Corrected});
        QVERIFY(link.dynamicRules.isEmpty());
        QCOMPARE(application.alertHistory(fixtureDetector).front().id, alerts.back().id);
        const auto firstWithdrawal = link.sentCommands().last();
        QCOMPARE(firstWithdrawal.action, DELETE_MATCHING_RULE_COMMAND);
        status.reset();
        application.correct(alerts.back().id, [&](const auto &result) { status = result.status; });
        QTRY_COMPARE(status, std::optional{CorrectionStatus::Corrected});
        QCOMPARE(link.sentCommands().last().action, DELETE_MATCHING_RULE_COMMAND);
        QCOMPARE(link.sentCommands().last().ruleId, firstWithdrawal.ruleId);
        QVERIFY(link.dynamicRules.isEmpty());
        QVERIFY(application.alertHistory(fixtureDetector).empty());
    }

    void registeredDetectorUsesTheApplicationAlertAndCorrectionPath_data() {
        QTest::addColumn<bool>("supportsCorrection");
        QTest::newRow("score-and-alert") << false;
        QTest::newRow("feedback-and-revocation") << true;
    }

    void registeredDetectorUsesTheApplicationAlertAndCorrectionPath() {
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
        QList<double> extra;
        QList<double> pst;
        QList<AnomalyProcessing::DetectorAlert> raised;
        connect(&application, &AdsApplication::detectorScore, [&](const DetectorScore &score) {
            if (score.detector == fixtureDetector)
                extra.append(score.output.score);
            if (score.detector == DetectorId::Pst)
                pst.append(score.output.score);
        });
        connect(&application, &AdsApplication::detectorAlert, [&](const auto &alert) {
            if (alert.alert.result.detector == fixtureDetector)
                raised.append(alert);
        });
        packets.tcp(80, true, false);
        application.pollTcp();
        QCOMPARE(extra, QList<double>{1.});
        QVERIFY(application.alertHistory(fixtureDetector).empty());
        packets.tcp(80, false, true);
        application.pollTcp();
        QCOMPARE(extra, (QList<double>{1., 2.}));
        QCOMPARE(pst.size(), 2);
        QCOMPARE(raised.size(), 1);
        const auto history = application.alertHistory(fixtureDetector);
        QCOMPARE(history.size(), std::size_t(1));
        const auto &alert = history.front();
        QCOMPARE(alert.id, raised.first().history.id);
        QCOMPARE(alert.result.output.score, 2.);
        QCOMPARE(alert.canCorrect(), supportsCorrection);
        if (!supportsCorrection) {
            QVERIFY(link.sentCommands().isEmpty());
            QVERIFY(!QFileInfo::exists("extension.feedback"));
            return;
        }

        QTRY_COMPARE(application.automaticPolicy().installedRules().size(), std::size_t(1));
        QCOMPARE(link.dynamicRules.size(), 1);
        QCOMPARE(link.dynamicRules.first().dest_port, 80);
        std::optional<CorrectionStatus> status;
        const auto finished = [&](const auto &result) { status = result.status; };
        link.lostReplies = 2;
        link.lookupUnreachable = true;
        application.correct(alert.id, finished);
        QTRY_COMPARE(status, std::optional{CorrectionStatus::RuleRemovalPending});
        QCOMPARE(readFile("extension.feedback"), QByteArray("12\n"));
        QVERIFY(link.dynamicRules.isEmpty());
        QCOMPARE(application.alertHistory(fixtureDetector).size(), std::size_t(1));

        link.lookupUnreachable = false;
        link.lostReplies = 2;
        status.reset();
        application.correct(alert.id, finished);
        QTRY_COMPARE(status, std::optional{CorrectionStatus::Corrected});
        QCOMPARE(readFile("extension.feedback"), QByteArray("12\n"));
        QVERIFY(link.dynamicRules.isEmpty());
        QVERIFY(application.alertHistory(fixtureDetector).empty());
    }

    void applicationFinishesAnOutstandingRuleRequestBeforeClearingItsSocket() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        auto settings = receiverSettings;
        settings.replace("tcp_generate_rules=false", "tcp_generate_rules=true");
        QVERIFY(writeReceiverFiles(settings));
        NetlinkFixture link;
        link.trackRules = true;
        link.waitForRuleReply = true;
        PacketReceiver receiver;
        PacketReceiverFixture packets(receiver);
        const auto runtime = bindAdsApplication(receiver, &link.manager());
        auto &application = *runtime;
        packets.tcp(22, false, false);
        application.pollTcp();
        QVERIFY(link.awaitingReply.tryAcquire(1, 1000));
        QVERIFY(application.automaticPolicy().installedRules().empty());

        QSemaphore shutdown;
        std::jthread releaseReply([&] {
            shutdown.acquire();
            link.continueReply.release();
        });
        shutdown.release();
        application.stop();
        QCoreApplication::processEvents();
        const auto sent = link.sentCommands();
        QCOMPARE(sent.size(), 2);
        QCOMPARE(sent.first().action, ADD_RULE_COMMAND);
        QCOMPARE(sent.last().action, CLEAR_AUTOMATIC_RULES_COMMAND);
        QVERIFY(link.dynamicRules.isEmpty());
    }

    void oversizedExtensionFeedbackKeepsTheScoreWithoutAStoredCorrection() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        auto detector = testDetector(true);
        detector.policy = {0., false};
        detector.scorer = DetectorScorers::ExtensionTcp{[](const TcpSequence &) {
            DetectorOutput scored{42.};
            scored.feedback = QByteArray(DetectorScorers::maximumFeedbackBytes + 1, 'a');
            return scored;
        }};
        DetectorScorers scorers;
        QVERIFY(scorers.registerDetector(std::move(detector)));
        PacketReceiver capture(std::move(scorers));
        PacketReceiverFixture packets(capture);
        const auto application = bindAdsApplication(capture, nullptr);
        packets.tcp(80, true, false);
        application->pollTcp();
        const auto alerts = application->alertHistory(fixtureDetector);
        QCOMPARE(alerts.size(), std::size_t(1));
        QCOMPARE(alerts.front().result.output.score, 42.);
        QVERIFY(!alerts.front().canCorrect());
    }

    void applicationStopWaitsForAcceptedFeedbackAndCancelsItsNotification() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        QSemaphore writing, resume;
        auto detector = testDetector(true);
        detector.policy.automaticReaction = false;
        detector.writeFeedback = [&](const QByteArray &record) -> std::optional<QString> {
            writing.release();
            if (!resume.tryAcquire(1, 2000) || !writeFile("extension.feedback", record))
                return QStringLiteral("Cannot write the test feedback.");
            return std::nullopt;
        };
        DetectorScorers scorers;
        QVERIFY(scorers.registerDetector(std::move(detector)));
        PacketReceiver capture(std::move(scorers));
        PacketReceiverFixture packets(capture);
        const auto application = bindAdsApplication(capture, nullptr);
        packets.tcp(80, true, false);
        packets.tcp(80, false, true);
        application->pollTcp();
        const auto alerts = application->alertHistory(fixtureDetector);
        QCOMPARE(alerts.size(), std::size_t(1));
        bool notified = false;
        application->correct(alerts.front().id, [&](const auto &) { notified = true; });
        QVERIFY(writing.tryAcquire(1, 1000));
        QVERIFY(!QFileInfo::exists("extension.feedback"));
        const auto release = std::async(std::launch::async, [&] {
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
            resume.release();
        });
        QElapsedTimer elapsed;
        elapsed.start();
        application->stop();
        QVERIFY(elapsed.elapsed() < 1500);
        QCOMPARE(readFile("extension.feedback"), QByteArray("12"));
        QCoreApplication::processEvents();
        QVERIFY(!notified);
    }

    void revocationDuringPublicationDrainsTheWorkerBeforePublishingTheNextRule() {
        NetlinkFixture link;
        link.trackRules = true;
        link.waitForRuleReply = true;
        AutomaticRules controller(bindPolicyKernel(&link.manager()));
        policy::RuleMatch match{policy::Direction::Input, 0xc0000202u,          {}, {}, 80,
                                policy::Protocol::Tcp,    policy::Verdict::Drop};
        const auto first = controller.enqueue(match, AutomaticRules::Origin::Tcp);
        QVERIFY(first);
        QVERIFY(link.awaitingReply.tryAcquire(1, 1500));
        match.destinationPort = 81;
        const auto second = controller.enqueue(match, AutomaticRules::Origin::Tcp);
        QVERIFY(second);
        match.destinationPort = 82;
        const auto cancelled = controller.enqueue(match, AutomaticRules::Origin::Tcp);
        QVERIFY(cancelled);
        bool removed = false;
        controller.revoke(*cancelled, [&](bool ok) { removed = ok; });
        QVERIFY(removed);
        removed = false;
        controller.revoke(*first, [&](bool ok) { removed = ok; });
        bool busy = false;
        controller.revoke(*second, [&](bool ok) { busy = !ok; });
        QVERIFY(busy);
        link.continueReply.release(2);
        QTRY_VERIFY(removed);
        QTRY_COMPARE(controller.installedRules().size(), std::size_t(1));
        QCOMPARE(controller.installedRules().front().id.value, second->id.value);
        const auto sent = link.sentCommands();
        QCOMPARE(sent.size(), 3);
        QCOMPARE(sent.at(0).action, ADD_RULE_COMMAND);
        QCOMPARE(sent.at(1).action, DELETE_MATCHING_RULE_COMMAND);
        QCOMPARE(sent.at(2).ruleId, second->id.value);
    }

    void clearingAutomaticRulesLeavesRulesOutsideThisSocket() {
        NetlinkFixture link;
        link.trackRules = true;
        link.dynamicRules.append({-40, 1, 0xc0000201, -1, 0, 80, 1, _DROP, ADS_RULE_ANY_DESTINATION});
        AutomaticRules controller(bindPolicyKernel(&link.manager()));
        QVERIFY(controller.loadInitial());
        const policy::RuleMatch match{policy::Direction::Input, 0xc0000202u,          {}, {}, 80,
                                      policy::Protocol::Tcp,    policy::Verdict::Drop};
        QVERIFY(controller.enqueue(match, AutomaticRules::Origin::Tcp));
        QTRY_COMPARE(controller.installedRules().size(), 2);
        QVERIFY(link.ownedAutomaticRules.contains(-41));

        controller.clearKernelRules();
        QCOMPARE(link.dynamicRules.size(), 1);
        QCOMPARE(link.dynamicRules.first().id_rule, -40);
        QCOMPARE(link.sentCommands().last().action, CLEAR_AUTOMATIC_RULES_COMMAND);
    }

    void settingsWaitForPacketProcessingAndApplyAtTheNextWindowBoundary() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        QVERIFY(writeFile("flow.samples", "8\n#window 20\n42 28 1 0 0 0 100 20 0\n"));
        PacketReceiver receiver;
        PacketReceiverFixture packets(receiver);
        CaptureDetection detectors(receiver);
        DetectionSettings settings(detectors);
        auto requested = settings.values();
        requested.flowWindow = 40;
        requested.tcpDepth = 5;
        requested.tcpRules = true;
        for (int i = 0; i < 10; ++i)
            packets.udp();

        auto processing = PacketReceiverFixture::holdProcessing(receiver);
        std::optional<detection::SettingsUpdate> applied;
        QVERIFY(!settings.apply(requested, [&](auto result) { applied = result; }));
        QCOMPARE(settings.apply(requested, [](const auto &) { QFAIL("A busy request completed"); }).value(),
                 DetectionSettings::Rejection::Busy);
        QCOMPARE(readFile("ads.settings"), receiverSettings);
        QVERIFY(!applied);
        processing.unlock();
        QTRY_VERIFY(applied.has_value());
        QVERIFY(applied->applied());
        QCOMPARE(settings.values().flowWindow, 40);
        QCOMPARE(receiver.getTcpDepth(), 5);
        QCOMPARE(receiver.flowWindowPacketLimit(), 40);

        FlowObservation result{};
        for (int i = 0; i < 39; ++i)
            packets.udp();
        QVERIFY(!assignObservation(receiver.takeFlowObservation(), result));
        packets.udp();
        QVERIFY(assignObservation(receiver.takeFlowObservation(), result));
        QCOMPARE(result.packetCount, 40);
        QCOMPARE(result.anomaly, 42.);

        PacketReceiver restarted;
        CaptureDetection restartedDetectors(restarted);
        DetectionSettings restored(restartedDetectors);
        QCOMPARE(restored.values().flowWindow, 40);
        QCOMPARE(restored.values().tcpDepth, 5);
        QVERIFY(restored.values().tcpRules);
    }

    void settingsWriteFailureLeavesTheRunningAndStoredSettingsIntact() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacketReceiver receiver;
        CaptureDetection detectors(receiver);
        DetectionSettings settings(detectors);
        auto requested = settings.values();
        requested.flowWindow = 40;
        QLockFile blocker("ads.settings.lock");
        QVERIFY(blocker.tryLock());
        const auto version = settings.active().modelVersion;
        std::optional<detection::SettingsUpdate> completed;
        QVERIFY(!settings.apply(requested, [&](auto result) { completed = result; }));
        QTRY_VERIFY(completed.has_value());
        QVERIFY(!completed->applied());
        QCOMPARE(completed->modelVersion, version);
        QCOMPARE(completed->failure.value(), detection::SettingsUpdate::Failure::SaveFailed);
        QCOMPARE(completed->path, receiver.dataFile("ads.settings"));
        QVERIFY(completed->detail.contains("in use"));
        QCOMPARE(receiver.flowWindowPacketLimit(), 20);
        QCOMPARE(settings.values().flowWindow, 20);
        QCOMPARE(readFile("ads.settings"), receiverSettings);
        QVERIFY(!settings.applying());
    }

    void flowCorrectionCannotWriteAnObservationFromBeforeAnInFlightSettingsUpdate() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacketReceiver receiver;
        PacketReceiverFixture packets(receiver);
        CaptureDetection detectors(receiver);
        const auto before = detectors.somMap();
        FlowObservation observation{};
        for (int i = 0; i < before.settings.flowWindow; ++i)
            packets.udp();
        QVERIFY(assignObservation(receiver.takeFlowObservation(), observation));
        auto requested = before.settings;
        ++requested.training.somIterations;
        QSemaphore prepared, commit;
        auto application = std::async(std::launch::async, [&] {
            return receiver.applySettings(requested, [&]() -> std::optional<detection::SettingsWriteError> {
                prepared.release();
                if (!commit.tryAcquire(1, 2000))
                    return detection::SettingsWriteError{receiver.dataFile("ads.settings"),
                                                         "Test did not release the update"};
                return {};
            });
        });
        QVERIFY(prepared.tryAcquire(1, 2000));
        packets.udp();
        QCOMPARE(detectors.somMap().version, before.version);
        auto correction =
            std::async(std::launch::async, [&] { return detectors.saveFlowCorrection(observation); });
        commit.release();
        const auto applied = application.get();
        QVERIFY(applied.applied());
        const auto after = detectors.somMap();
        QCOMPARE(after.version, applied.modelVersion);
        QVERIFY(after.version != before.version);
        QCOMPARE(after.settings.training.somIterations, requested.training.somIterations);
        const auto failure = correction.get();
        QVERIFY(failure);
        QCOMPARE(failure->reason, detection::FeedbackError::Reason::PreviousFlowModel);
        QVERIFY(failure->path.endsWith("flow.samples"));
        QCOMPARE(readFile("flow.samples"), QByteArray("8\n25 0 0 0 0 0 0 0 0\n"));
    }

    void trainingSavesRecordedWindowsAndReloadsAtTheNextBoundary() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacketReceiver receiver;
        PacketReceiverFixture packets(receiver);
        CaptureDetection detectors(receiver);
        FlowTraining training(detectors);
        training.start(42);
        for (int i = 0; i < 20; ++i)
            packets.udp();
        QVERIFY(!training.stop());
        const auto previousSamples = readFile("flow.samples");
        QLockFile blocker("flow.samples.lock");
        QVERIFY(blocker.tryLock());
        QVERIFY(training.save(false));
        QCOMPARE(readFile("flow.samples"), previousSamples);
        blocker.unlock();
        QVERIFY(!training.save(false));

        const auto version = receiver.currentFlowModelVersion();
        packets.udp();
        detectors.reloadFlowModel();
        QVERIFY(receiver.currentFlowModelVersion() != version);
        FlowObservation result{};
        for (int i = 0; i < 19; ++i)
            packets.udp();
        QVERIFY(!assignObservation(receiver.takeFlowObservation(), result));
        packets.udp();
        QVERIFY(assignObservation(receiver.takeFlowObservation(), result));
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
        QList<detection::TcpPredictor> predictors;
        QList<FlowFeatures> windows;
        PacketReceiver receiver(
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
        PacketReceiverFixture packets(receiver);
        CaptureDetection detectors(receiver);
        AnomalyProcessing processing(detectors);
        packets.tcp(80, true, false);
        for (int i = 0; i < 3; ++i)
            packets.tcp(80, false, true);
        for (int i = 0; i < 15; ++i)
            packets.udp();
        QCOMPARE(sequences, (QList<QByteArray>{"1", "12", "122", "222"}));
        QCOMPARE(contexts.last(), QByteArray("1"));
        const auto http = detection::TcpPredictor::Http;
        QCOMPARE(predictors, (QList<detection::TcpPredictor>{http, http, http, http}));
        QVERIFY(windows.isEmpty());
        packets.udp();
        QCOMPARE(windows.size(), 1);
        QCOMPARE(windows.first().coefficients().size(), 8);
        QCOMPARE(windows.first().coefficients()[4], 1.);
        QCOMPARE(windows.first().coefficients()[5], 80.);

        const int threshold = 40;
        const bool generate = false;
        int tcpAlerts = 0;
        processing.processTcp(
            {threshold, generate}, detection::TcpReactionPorts::Any, {}, [&](const auto &update) {
                ++tcpAlerts;
                QCOMPARE(update.alert.score, 71.);
                QCOMPARE(processing.history().find(update.alert.history.id)->result.output.score, 71.);
            });
        QCOMPARE(tcpAlerts, 4);
        int flowAlerts = 0;
        processing.processFlow({threshold, generate}, {}, [&](const auto &update) {
            ++flowAlerts;
            QCOMPARE(update.score, 83.);
            const auto *alert = processing.history().find(update.history.id);
            QVERIFY(alert);
            QCOMPARE(alert->result.output.winner, std::optional{17});
            QCOMPARE(std::get<FlowObservation>(alert->result.detail).flow_udp_count, 80.);
        });
        QCOMPARE(flowAlerts, 1);
    }

    void additionalTcpScorerPublishesObservationsAlongsidePstOnTheSameInput() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        const DetectorId detector{42};
        DetectorScorers scorers;
        QVERIFY(scorers.registerDetector(
            {detector, DetectorScorers::ExtensionTcp{[](const TcpSequence &input) {
                 return DetectorOutput{double(input.history.size() - input.contextLength)};
             }}}));
        PacketReceiver receiver(std::move(scorers));
        PacketReceiverFixture packets(receiver);
        CaptureDetection detectors(receiver);
        QList<double> observations;
        AnomalyProcessing processing(detectors, nullptr,
                                     {[&](const DetectorScore &score) {
                                          if (score.detector != detector)
                                              return;
                                          QVERIFY(!score.output.winner);
                                          observations.append(score.output.score);
                                      },
                                      {}});
        packets.tcp(80, true, false);
        packets.tcp(80, false, true);

        QList<double> pst;
        const int threshold = 40;
        const bool generate = false;
        processing.processTcp({threshold, generate}, detection::TcpReactionPorts::Any,
                              [&](double score) { pst.append(score); });
        QCOMPARE(pst.size(), 2);
        QVERIFY(std::abs(pst.first() - 7.5932750813616812) < 1e-10);
        QVERIFY(std::abs(pst.last() - 3.8309464179295505) < 1e-10);

        processing.processDetectorScores();
        QCOMPARE(observations, (QList<double>{1., 2.}));
        QCOMPARE(receiver.droppedAnomalyCount(), quint64(0));
    }

    void additionalFlowScoresKeepTheLatestObservationsWhenTheQueueFills() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        int scored = 0;
        const DetectorId detector{17};
        DetectorScorers scorers;
        scorers.flow = [](const FlowFeatures &) { return std::nullopt; };
        QVERIFY(scorers.registerDetector({detector, DetectorScorers::ExtensionFlow{[&](const FlowFeatures &) {
                                              return DetectorOutput{83., ++scored};
                                          }}}));
        PacketReceiver receiver(std::move(scorers));
        receiver.setFlowWindowPacketLimit(1);
        PacketReceiverFixture packets(receiver);
        CaptureDetection detectors(receiver);
        QList<int> winners;
        AnomalyProcessing processing(detectors, nullptr,
                                     {[&](const DetectorScore &score) {
                                          QCOMPARE(score.detector, detector);
                                          QVERIFY(score.output.winner);
                                          QCOMPARE(score.output.score, 83.);
                                          winners.append(*score.output.winner);
                                      },
                                      {}});
        const int limit = PacketReceiver::anomalyQueueLimit;
        for (int i = 0; i < limit + 3; ++i)
            packets.udp();
        QCOMPARE(receiver.droppedAnomalyCount(), quint64(3));
        QCOMPARE(receiver.droppedCaptureCount(), quint64(0));

        while (winners.size() < limit) {
            const auto before = winners.size();
            processing.processDetectorScores();
            QVERIFY(winners.size() > before);
        }
        QCOMPARE(winners.size(), limit);
        for (int i = 0; i < limit; ++i)
            QCOMPARE(winners.at(i), i + 4);
    }

    void disabledReactionsAndMixedFlowTrafficStillProduceAlertsWithoutRules() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        DetectorScorers scorers;
        scorers.flow = [](const FlowFeatures &) { return FlowScore{83., 17}; };
        PacketReceiver receiver(std::move(scorers));
        PacketReceiverFixture packets(receiver);
        NetlinkFixture link;
        AutomaticRules automatic(bindPolicyKernel(&link.manager()));
        AlertReactions reactions(automatic);
        CaptureDetection detectors(receiver);
        AnomalyProcessing processing(detectors, &reactions);
        packets.tcp(22, false, false);
        packets.udp();
        for (int i = 2; i < receiver.flowWindowPacketLimit(); ++i)
            packets.icmpEcho();

        const int threshold = 40;
        const bool disabled = false, enabled = true;
        int tcpAlerts = 0, flowAlerts = 0;
        processing.processTcp({threshold, disabled}, detection::TcpReactionPorts::Any, {},
                              [&](const auto &) { ++tcpAlerts; });
        processing.processFlow({threshold, enabled}, {}, [&](const auto &update) {
            ++flowAlerts;
            const auto *alert = processing.history().find(update.history.id);
            QVERIFY(alert);
            QVERIFY(!alert->result.output.target);
        });
        QCOMPARE(tcpAlerts, 1);
        QCOMPARE(flowAlerts, 1);
        QVERIFY(link.sentCommands().isEmpty());
        QVERIFY(link.dynamicRules.isEmpty());
    }

    void tcpReportsAllScoresAndStoresOnlyThresholdMatches() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        std::srand(1729);
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacketReceiver receiver;
        PacketReceiverFixture packets(receiver);
        NetlinkFixture link;
        link.trackRules = true;
        link.lostReplies = 2;
        AutomaticRules automaticRules(bindPolicyKernel(&link.manager()));
        AlertReactions reactions(automaticRules);
        CaptureDetection detectors(receiver);
        AnomalyProcessing processing(detectors, &reactions);
        packets.tcp(80, true, false);
        packets.tcp(22, false, false);

        const int threshold = receiver.getTcpAnomalyLimit();
        const bool generate = true;
        QList<double> scores;
        QList<AnomalyProcessing::TcpAlertUpdate> updates;
        processing.processTcp(
            {threshold, generate}, detection::TcpReactionPorts::Source,
            [&](double score) { scores.append(score); }, [&](const auto &update) { updates.append(update); });

        QCOMPARE(scores.size(), 2);
        QVERIFY(scores.first() < threshold);
        QVERIFY(scores.last() >= threshold);
        QCOMPARE(updates.size(), 1);
        const auto &update = updates.first().alert;
        const auto *alert = processing.history().find(update.history.id);
        QVERIFY(alert);
        QCOMPARE(std::get<TcpObservation>(alert->result.detail).predictor, detection::TcpPredictor::Ssh);
        QCOMPARE(alert->result.output.score, scores.last());
        QTRY_COMPARE(automaticRules.installedRules().size(), 1);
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
        PacketReceiver receiver;
        PacketReceiverFixture packets(receiver);
        NetlinkFixture link;
        link.trackRules = true;
        AutomaticRules automaticRules(bindPolicyKernel(&link.manager()));
        AlertReactions reactions(automaticRules);
        CaptureDetection detectors(receiver);
        AnomalyProcessing processing(detectors, &reactions);
        packets.tcp(22, false, false);

        const bool generate = true;
        const int threshold = receiver.getTcpAnomalyLimit();
        AlertId id = AlertId::Invalid;
        processing.processTcp({threshold, generate}, detection::TcpReactionPorts::Any, {},
                              [&](const auto &update) { id = update.alert.history.id; });
        QVERIFY(id != AlertId::Invalid);
        QTRY_COMPARE(automaticRules.installedRules().size(), 1);
        QCOMPARE(link.dynamicRules.size(), 1);
        link.clearSentCommands();

        std::optional<CorrectionStatus> status;
        detection::FeedbackFailure failure;
        const auto finished = [&](const auto &result) {
            status = result.status;
            failure = result.error;
        };
        const auto initialSamples = readFile("ssh.samples");
        QVERIFY(writeFile("ssh.samples",
                          "#feedback-epoch 33f52b70-30c1-4b95-8fc6-8b2b478752f2\n" + initialSamples));
        reactions.correct(processing, id, finished);
        QTRY_COMPARE(status, std::optional{CorrectionStatus::SaveFailed});
        QVERIFY(failure);
        QCOMPARE(failure->reason, detection::FeedbackError::Reason::SamplesChanged);
        QVERIFY(failure->path.endsWith("ssh.samples"));
        QVERIFY(link.sentCommands().isEmpty());
        QVERIFY(!QFileInfo::exists("ssh.feedback"));
        QVERIFY(writeFile("ssh.samples", initialSamples));

        status.reset();
        QVERIFY(QDir().mkdir("ssh.feedback"));
        reactions.correct(processing, id, finished);
        QTRY_COMPARE(status, std::optional{CorrectionStatus::SaveFailed});
        QVERIFY(failure);
        QCOMPARE(failure->reason, detection::FeedbackError::Reason::WriteFailed);
        QVERIFY(failure->path.endsWith("ssh.feedback"));
        QVERIFY(!failure->detail.isEmpty());
        QCOMPARE(processing.history().find(id)->correction, AlertHistory::CorrectionPhase::Open);
        QVERIFY(link.sentCommands().isEmpty());
        QCOMPARE(link.dynamicRules.size(), 1);
        QVERIFY(QDir().rmdir("ssh.feedback"));

        status.reset();
        link.acknowledgement = false;
        reactions.correct(processing, id, finished);
        QTRY_COMPARE(status, std::optional{CorrectionStatus::RuleRemovalPending});
        QCOMPARE(processing.history().find(id)->correction, AlertHistory::CorrectionPhase::Saved);
        QCOMPARE(link.dynamicRules.size(), 1);
        const auto saved = readFile("ssh.feedback");
        QVERIFY(!saved.isEmpty());

        status.reset();
        link.acknowledgement = true;
        link.lostReplies = 2;
        link.lookupUnreachable = true;
        reactions.correct(processing, id, finished);
        QTRY_COMPARE(status, std::optional{CorrectionStatus::RuleRemovalPending});
        QCOMPARE(processing.history().find(id)->correction, AlertHistory::CorrectionPhase::Saved);
        QVERIFY(link.dynamicRules.isEmpty());
        QCOMPARE(readFile("ssh.feedback"), saved);

        status.reset();
        link.lostReplies = 2;
        link.lookupUnreachable = false;
        reactions.correct(processing, id, finished);
        QTRY_COMPARE(status, std::optional{CorrectionStatus::Corrected});
        QVERIFY(!processing.history().find(id));
        QVERIFY(link.dynamicRules.isEmpty());
        QCOMPARE(readFile("ssh.feedback"), saved);

        link.clearSentCommands();
        reactions.correct(processing, id, finished);
        QCOMPARE(status, std::optional{CorrectionStatus::Unavailable});
        QVERIFY(link.sentCommands().isEmpty());
    }

    void flowReportsAllScoresAndWithdrawsRulesFromThePreviousModel() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        std::srand(1729);
        QVERIFY(writeReceiverFiles(receiverSettings));
        QVERIFY(writeFile("flow.samples", "9\n#window 20\n0 84 1 100 0 0 0 0 0 10\n"
                                          "85 84 1 100 0 0 0 0 0 1000\n"));
        PacketReceiver receiver;
        PacketReceiverFixture packets(receiver);
        NetlinkFixture link;
        link.trackRules = true;
        AutomaticRules automaticRules(bindPolicyKernel(&link.manager()));
        AlertReactions reactions(automaticRules);
        CaptureDetection detectors(receiver);
        AnomalyProcessing processing(detectors, &reactions);
        for (auto interval : {std::chrono::milliseconds(100), std::chrono::milliseconds(1)}) {
            for (int i = 0; i < receiver.flowWindowPacketLimit(); ++i) {
                packets.icmpEcho();
                packets.advance(interval);
            }
        }

        const int threshold = receiver.getFlowAnomalyLimit();
        const bool generate = true;
        QList<double> scores;
        QList<int> winners;
        QList<AnomalyProcessing::AlertUpdate> updates;
        processing.processFlow(
            {threshold, generate},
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
        const auto *alert = processing.history().find(update.history.id);
        QVERIFY(alert);
        QCOMPARE(std::get<FlowObservation>(alert->result.detail).modelVersion,
                 receiver.currentFlowModelVersion());
        QCOMPARE(alert->result.output.winner, std::optional{winners.last()});
        QCOMPARE(std::get<FlowObservation>(alert->result.detail).flow_icmp_count, 100.);
        QTRY_COMPARE(automaticRules.installedRules().size(), 1);
        QCOMPARE(link.dynamicRules.size(), 1);
        QCOMPARE(link.sentCommands().first().protocol, 3u);

        const QByteArray replacement("9\n#window 20\n0 28 1 0 0 0 100 20 0 1000\n");
        QVERIFY(writeFile("flow.samples", replacement));
        receiver.reloadFlowModel();
        QVERIFY(receiver.currentFlowModelVersion() !=
                std::get<FlowObservation>(alert->result.detail).modelVersion);
        std::optional<CorrectionStatus> status;
        reactions.correct(processing, update.history.id, [&](const auto &result) { status = result.status; });
        QTRY_COMPARE(status, std::optional{CorrectionStatus::PreviousFlowModel});
        QVERIFY(!processing.history().find(update.history.id));
        QVERIFY(link.dynamicRules.isEmpty());
        QCOMPARE(readFile("flow.samples"), replacement);
    }
};

QTEST_GUILESS_MAIN(AnomalyProcessingTest)
#include "test_anomaly_processing.moc"
