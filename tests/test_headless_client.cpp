#include "Capture/packet_receiver.h"
#include "netlink_fixture.h"
#include "receiver_packet_fixture.h"
#include "runtime_client_fixture.h"

#include <QtTest>
#include <QScopeGuard>
#include <atomic>
#include <cmath>
#include <cstdlib>
#include <future>

class HeadlessClientTest : public QObject {
    Q_OBJECT

  private slots:
    void applicationsKeepTheirOwnSettingsAndDatabaseAfterTheWorkingDirectoryChanges() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(QDir().mkdir("first"));
        QVERIFY(QDir().mkdir("second"));
        QVERIFY(QDir::setCurrent("first"));
        const auto firstSettings = receiverSettings + "# preserved\nextra_setting=experimental\n";
        QVERIFY(writeReceiverFiles(firstSettings));
        PacketReceiver firstCapture;
        const auto first = bindAdsApplication(firstCapture, nullptr);
        QVERIFY(QDir::setCurrent("../second"));
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacketReceiver secondCapture;
        const auto second = bindAdsApplication(secondCapture, nullptr);

        auto requested = first->settings().values();
        requested.flowWindow = 30;
        requested.tcpDropPorts = detection::TcpReactionPorts::Destination;
        std::optional<detection::SettingsUpdate> applied;
        QVERIFY(!first->settings().apply(requested, [&](auto result) { applied = result; }));
        QTRY_VERIFY(applied.has_value());
        QVERIFY(applied->applied());
        QCOMPARE(second->settings().values().flowWindow, 20);
        QCOMPARE(readFile("ads.settings"), receiverSettings);
        const auto persisted = readFile("../first/ads.settings");
        QVERIFY(persisted.contains("flow_packs_max_count=30"));
        QVERIFY(persisted.contains("tcp_drop_ports=3"));
        QVERIFY(persisted.contains("# preserved\nextra_setting=experimental\n"));
        QVERIFY(QDir::setCurrent("../first"));
        PacketReceiver restarted;
        QCOMPARE(restarted.activeSettings().values.flowWindow, requested.flowWindow);
        QCOMPARE(restarted.getTcpDropPorts(), requested.tcpDropPorts);
        QVERIFY(QDir::setCurrent("../second"));

        const auto written = first->policyOperations().add({runtime_client_fixture::manualRule});
        QCOMPARE(written.status, PolicyOperations::Status::SavedLocally);
        QVERIFY(QFileInfo::exists("../first/db_firewall.sqlite"));
        QVERIFY(!QFileInfo::exists("db_firewall.sqlite"));
        QCOMPARE(first->policyOperations().readSaved(false).rules.size(), 1);
        QVERIFY(second->policyOperations().readSaved(false).rules.isEmpty());
    }

    void tcpTrainingProfilesWriteTheirOwnSamples_data() {
        using detection::LearnProtocol;
        QTest::addColumn<LearnProtocol>("profile");
        QTest::addColumn<int>("port");
        QTest::addColumn<QString>("file");
        QTest::newRow("ftp") << LearnProtocol::Ftp << 21 << QString("ftp.samples");
        QTest::newRow("https") << LearnProtocol::Https << 443 << QString("https.samples");
        QTest::newRow("other") << LearnProtocol::Other << 65535 << QString("common.samples");
        QTest::newRow("all") << LearnProtocol::All << 443 << QString("common.samples");
    }

    void tcpTrainingProfilesWriteTheirOwnSamples() {
        QFETCH(detection::LearnProtocol, profile);
        QFETCH(int, port);
        QFETCH(QString, file);
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacketReceiver capture;
        PacketReceiverFixture packets(capture);
        const auto application = bindAdsApplication(capture, nullptr);
        auto training = application->tcpTraining();
        const auto before = readFile(file);
        training.start(profile);
        packets.tcp(static_cast<std::uint16_t>(port), true, false);
        packets.tcp(static_cast<std::uint16_t>(port), false, true, false);
        QCOMPARE(training.stopAndSave(true).status, TcpTraining::SaveStatus::Saved);
        QCOMPARE(readFile(file), before + "12\n");
    }

    void rejectedSomRebuildLeavesActiveAndSavedSettingsUntouched() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        NetlinkFixture link;
        const auto application =
            composeAdsApplication(std::make_unique<PacketReceiver>(), link.takeManager());
        const auto model = application->somMap();
        const auto initial = application->settings().values();
        auto requested = initial;
        ++requested.training.somIterations;
        requested.flowWindow += 10;

        QVERIFY(writeFile("flow.samples", "invalid dimension\n"));
        std::optional<detection::SettingsUpdate> applied;
        QVERIFY(!application->settings().apply(requested, [&](auto result) { applied = result; }));
        QTRY_VERIFY(applied.has_value());
        QVERIFY(!applied->applied());
        QCOMPARE(applied->modelVersion, model.version);
        QCOMPARE(applied->failure.value(), detection::SettingsUpdate::Failure::ModelPreparationFailed);
        QVERIFY(applied->detail.contains("flow.samples"));
        QCOMPARE(application->somMap().version, model.version);
        QCOMPARE(application->settings().values().flowWindow, initial.flowWindow);
        QCOMPARE(readFile("ads.settings"), receiverSettings);
        QVERIFY(writeFile("flow.samples", "8\n25 0 0 0 0 0 0 0 0\n"));
        PacketReceiver restarted;
        QCOMPARE(restarted.activeSettings().values.flowWindow, initial.flowWindow);
    }

    void settingsReportRejectionReasonsWithoutStartingAnUpdate() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacketReceiver capture;
        const auto application = bindAdsApplication(capture, nullptr);
        auto &settings = application->settings();
        const auto unexpectedCompletion = [](const auto &) { QFAIL("A rejected request completed"); };
        auto requested = settings.values();
        requested.flowWindow = settings.maximumFlowWindow() + 1;

        QCOMPARE(settings.apply(requested, unexpectedCompletion).value(),
                 DetectionSettings::Rejection::OutOfRange);
        QVERIFY(!settings.applying());
        application->stop();
        QCOMPARE(settings.apply(settings.values(), unexpectedCompletion).value(),
                 DetectionSettings::Rejection::Stopping);
    }

    void pendingPolicyIsReconciledAfterTheSubmittingClientDisconnects_data() {
        QTest::addColumn<bool>("asynchronous");
        QTest::newRow("direct") << false;
        QTest::newRow("submitted") << true;
    }

    void pendingPolicyIsReconciledAfterTheSubmittingClientDisconnects() {
        using namespace runtime_client_fixture;
        QFETCH(bool, asynchronous);
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeInputs());
        NetlinkFixture link;
        link.trackRules = true;
        const auto application = composeAdsApplication(createCapture(), link.takeManager());
        QCOMPARE(application->initializePolicy().saved.status, PolicyOperations::Status::Applied);

        link.clearSentCommands();
        link.discardReplacement = true;
        link.lostReplies = 2;
        if (asynchronous) {
            std::optional<PolicyOperations::Status> published;
            bool notified = false;
            const auto update =
                connect(application.get(), &AdsApplication::savedPolicyUpdated, this, [&](const auto &saved) {
                    if (saved)
                        published = saved->status;
                });
            const auto disconnectUpdate = qScopeGuard([&] { disconnect(update); });
            {
                QObject client;
                QVERIFY(application->submitPolicyChange(QList<policy::CreateRule>{manualRule}, client,
                                                        [&](const auto &) { notified = true; }));
            }
            QTRY_COMPARE(published, std::optional{PolicyOperations::Status::Pending});
            QVERIFY(!notified);
            QCOMPARE(application->policyOperations().readSaved(false).rules.size(), 1);
        } else {
            QObject client;
            connect(application.get(), &AdsApplication::savedPolicyRefreshed, &client,
                    [] { QFAIL("Reconciliation finished before the client disconnected"); });
            const auto outcome = application->policyOperations().add({manualRule});
            QCOMPARE(outcome.status, PolicyOperations::Status::Pending);
            QVERIFY(outcome.persisted);
        }
        const auto synchronization = application->policySynchronization();
        QVERIFY(synchronization.issue);
        QVERIFY(synchronization.desired && synchronization.desired->rules().size() == 1);
        QVERIFY(synchronization.lastConfirmed && synchronization.lastConfirmed->rules().empty());
        QVERIFY(link.savedRules.isEmpty());

        QSignalSpy reconciled(application.get(), &AdsApplication::savedPolicyRefreshed);
        link.discardReplacement = false;
        QTRY_COMPARE_WITH_TIMEOUT(reconciled.count(), 1, 6500);
        const auto confirmed = application->policySynchronization();
        QVERIFY(confirmed.lastConfirmed && confirmed.lastConfirmed->rules().size() == 1);
        QVERIFY(confirmed.confirmationAge());
        QVERIFY(!confirmed.nextAttempt);
        QVERIFY(!confirmed.issue);
        QCOMPARE(link.savedRules.size(), 1);
        QCOMPARE(link.savedRules.first().dest_port, 443);
        QList<QByteArray> payloads;
        for (const auto &command : link.sentCommands()) {
            if (command.action == REPLACE_SAVED_RULES_COMMAND)
                payloads.append(command.replacementPayload);
        }
        QCOMPARE(payloads.size(), 3);
        QCOMPARE(payloads.first(), payloads.at(1));
        QCOMPARE(payloads.first(), payloads.last());
    }

    void acceptedAsynchronousMutationSurvivesClientDestruction() {
        using namespace runtime_client_fixture;
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeInputs());
        NetlinkFixture link;
        link.trackRules = true;
        const auto application = composeAdsApplication(createCapture(), link.takeManager());
        QCOMPARE(application->initializePolicy().saved.status, PolicyOperations::Status::Applied);
        link.waitForReplacementReply = true;
        bool notified = false;
        auto client = std::make_unique<QObject>();
        QSignalSpy policyPublished(application.get(), &AdsApplication::savedPolicyUpdated);
        QVERIFY(application->submitPolicyChange(QList<policy::CreateRule>{manualRule}, *client,
                                                [&](const auto &) { notified = true; }));
        QVERIFY(link.awaitingReply.tryAcquire(1, 1500));
        client.reset();
        link.continueReply.release();
        QTRY_COMPARE(policyPublished.size(), 1);
        QVERIFY(!notified);
        QCOMPARE(link.savedRules.size(), 1);
        auto saved = application->policyOperations().readSaved(false);
        QVERIFY(saved.loaded());
        QCOMPARE(saved.rules.size(), 1);
        QCOMPARE(saved.rules.first().rule.match, manualRule.match);
    }

    void aFollowingMutationWaitsForPublicationToSubscribers() {
        using namespace runtime_client_fixture;
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeInputs());
        PacketReceiver capture;
        const auto application = bindAdsApplication(capture, nullptr);
        QObject client;
        auto following = manualRule;
        following.match.destinationPort = 8443;
        std::optional<PolicyOperations::ChangeResult> duringPublication;
        connect(application.get(), &AdsApplication::savedPolicyUpdated, &client, [&](const auto &saved) {
            if (saved && saved->rules.size() == 1)
                duringPublication = application->policyOperations().add({following});
        });
        QVERIFY(application->submitPolicyChange(QList<policy::CreateRule>{manualRule}, client, {}));
        QTRY_VERIFY(duringPublication.has_value());
        QCOMPARE(duringPublication->error, std::optional{policy::RuleChangeError::Busy});
        QCOMPARE(application->policyOperations().add({following}).status,
                 PolicyOperations::Status::SavedLocally);
    }

    void policyCompletionRunsOnTheClientsThread() {
        using namespace runtime_client_fixture;
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeInputs());
        PacketReceiver capture;
        const auto application = bindAdsApplication(capture, nullptr);
        std::atomic<int> delivered = 0;
        QThread clientThread;
        auto *client = new QObject;
        client->moveToThread(&clientThread);
        connect(&clientThread, &QThread::finished, client, &QObject::deleteLater);
        clientThread.start();
        const auto stop = qScopeGuard([&] {
            clientThread.quit();
            clientThread.wait();
        });
        QVERIFY(application->submitPolicyChange(
            QList<policy::CreateRule>{manualRule}, *client, [&](const auto &result) {
                delivered = result && result->status == PolicyOperations::Status::SavedLocally &&
                                    QThread::currentThread() == &clientThread
                                ? 1
                                : -1;
            }));
        QTRY_VERIFY(delivered.load() != 0);
        QCOMPARE(delivered.load(), 1);
    }

    void conflictingPolicyOperationsAreRejectedWhilePublicationIsInFlight() {
        using namespace runtime_client_fixture;
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeInputs());
        NetlinkFixture link;
        const auto application = composeAdsApplication(createCapture(), link.takeManager());
        QCOMPARE(application->initializePolicy().saved.status, PolicyOperations::Status::Applied);

        link.clearSentCommands();
        link.waitForReplacementReply = true;
        QSignalSpy activity(application.get(), &AdsApplication::policyRefreshActivity);
        auto writer =
            std::async(std::launch::async, [&] { return application->policyOperations().add({manualRule}); });
        QVERIFY(link.awaitingReply.tryAcquire(1, 1500));
        QTRY_VERIFY(!activity.isEmpty() && activity.last().first().toBool());
        QVERIFY(application->policyRefreshActive());

        auto other = manualRule;
        other.match.destinationPort = 8443;
        auto rejected = application->policyOperations().add({other});
        QCOMPARE(rejected.error, std::optional{policy::RuleChangeError::Busy});
        QVERIFY(!application->setFiltering(false));
        application->synchronizePolicy(false);
        link.continueReply.release();
        QCOMPARE(writer.get().status, PolicyOperations::Status::Applied);
        QTRY_VERIFY(!activity.last().first().toBool());
        QCOMPARE(link.sentCommands().size(), 1);
        QCOMPARE(link.savedRules.size(), 1);
        QCOMPARE(link.savedRules.first().dest_port, 443);

        application->stop();
        rejected = application->policyOperations().add({other});
        QCOMPARE(rejected.error, std::optional{policy::RuleChangeError::Busy});
        QCOMPARE(link.sentCommands().size(), 1);
    }

    void stoppingDrainsAnInFlightSavedPolicyPublication() {
        using namespace runtime_client_fixture;
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeInputs());
        NetlinkFixture link;
        const auto application = composeAdsApplication(createCapture(), link.takeManager());
        QCOMPARE(application->initializePolicy().saved.status, PolicyOperations::Status::Applied);
        link.clearSentCommands();
        link.waitForReplacementReply = true;
        auto writer =
            std::async(std::launch::async, [&] { return application->policyOperations().add({manualRule}); });
        QVERIFY(link.awaitingReply.tryAcquire(1, 1500));
        QVERIFY(application->policyRefreshActive());
        auto kernel = std::async(std::launch::async, [&] {
            QThread::msleep(25);
            link.continueReply.release();
        });
        application->stop();
        kernel.get();

        QCOMPARE(writer.get().status, PolicyOperations::Status::Applied);
        QVERIFY(!application->policyRefreshActive());
        const auto saved = application->policyOperations().readSaved(false);
        QVERIFY(saved.loaded());
        QCOMPARE(saved.rules.size(), 1);
        QCOMPARE(saved.rules.first().rule.match, manualRule.match);
        const auto commands = link.sentCommands();
        QCOMPARE(commands.size(), 1);
        QCOMPARE(commands.first().action, REPLACE_SAVED_RULES_COMMAND);
    }

    void readsAndCorrectsAlertsAndChangesPolicyThroughThePublicApplication() {
        using namespace runtime_client_fixture;
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        std::srand(1729);
        QVERIFY(writeInputs());
        CaptureDevice file;
        NetlinkFixture link;
        link.trackRules = true;
        const auto application = composeAdsApplication(createCapture(), link.takeManager());
        const auto initial = application->initializePolicy();
        QCOMPARE(initial.saved.status, PolicyOperations::Status::Applied);

        QList<QPair<DetectorId, double>> first, second;
        const auto subscribe = [&](auto &buffer) {
            connect(application.get(), &AdsApplication::detectorScore, this,
                    [&buffer](const DetectorScore &score) {
                        buffer.append({score.detector, score.output.score});
                    });
        };
        subscribe(first);
        subscribe(second);
        application->startCapture();
        application->startMonitoring();
        QTRY_COMPARE(first.size(), 3);
        QCOMPARE(first, second);
        QList<double> tcp;
        for (const auto &score : first)
            if (score.first == DetectorId::Pst)
                tcp.append(score.second);
        QCOMPARE(tcp.size(), 2);
        QVERIFY(std::abs(tcp.front() - firstTcpScore) < 1e-10);
        QVERIFY(std::abs(tcp.back() - secondTcpScore) < 1e-10);

        const auto history = application->alertHistory(DetectorId::Pst);
        QCOMPARE(history.size(), std::size_t(1));
        QCOMPARE(history.front().result.output.score, tcp.front());
        const auto map = application->somMap();
        QVERIFY(map.winner);
        const auto cell = application->somCell(*map.winner / map.columns, *map.winner % map.columns);
        QVERIFY(cell);
        QVERIFY(!application->somCell(-1, 0));
        QVERIFY(!application->somCell(0, map.columns));
        QCOMPARE(cell->version, map.version);
        QCOMPARE(cell->weights.size(), std::size_t(8));
        QCOMPARE(cell->score, map.cells.at(*map.winner));

        QTRY_COMPARE(application->automaticPolicy().installedRules().size(), std::size_t(1));
        std::optional<AlertCorrectionStatus> status;
        application->correct(history.front().id, [&](const auto &result) { status = result.status; });
        QTRY_COMPARE(status, std::optional{AlertCorrectionStatus::Corrected});
        QVERIFY(application->alertHistory(DetectorId::Pst).empty());
        QVERIFY(!readFile("http.feedback").isEmpty());
        QVERIFY(link.dynamicRules.isEmpty());

        auto &policy = application->policyOperations();
        const auto change = policy.add({manualRule});
        QCOMPARE(change.status, PolicyOperations::Status::Applied);
        const auto stored = policy.readSaved(false);
        QVERIFY(stored.desired);
        QCOMPARE(stored.desired->rules().front().match, manualRule.match);
        const auto applied = policy.inspect().saved;
        QVERIFY(applied);
        QCOMPARE(applied->front().match, manualRule.match);
        QCOMPARE(link.savedRules.size(), 1);
        QCOMPARE(link.savedRules.first().dest_port, 443);

        application->stop();
        application->pollTcp();
        QCOMPARE(first.size(), 3);
        QCOMPARE(first, second);
    }
};

QTEST_GUILESS_MAIN(HeadlessClientTest)
#include "test_headless_client.moc"
