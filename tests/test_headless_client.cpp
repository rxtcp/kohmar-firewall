#include "Common/packet_receiver.h"
#include "netlink_fixture.h"
#include "runtime_client_fixture.h"

#include <QtTest>
#include <cmath>
#include <cstdlib>
#include <future>

class HeadlessClientTest : public QObject {
    Q_OBJECT

  private slots:
    void pendingPolicyIsReconciledAfterTheSubmittingClientDisconnects() {
        using namespace runtime_client_fixture;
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
        {
            QObject client;
            connect(application.get(), &AdsApplication::savedPolicyRefreshed, &client,
                    [] { QFAIL("Reconciliation finished before the client disconnected"); });
            const auto outcome = application->policyOperations().add({manualRule});
            QCOMPARE(outcome.status, PolicyOperations::Status::Pending);
            QVERIFY(outcome.persisted);
        }
        QVERIFY(link.savedRules.isEmpty());

        QSignalSpy reconciled(application.get(), &AdsApplication::savedPolicyRefreshed);
        link.discardReplacement = false;
        QTRY_COMPARE_WITH_TIMEOUT(reconciled.count(), 1, 6500);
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
