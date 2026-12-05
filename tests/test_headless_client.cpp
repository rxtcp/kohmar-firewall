#include "Common/packsreceiver.h"
#include "netlink_fixture.h"
#include "runtime_client_fixture.h"

#include <QtTest>
#include <cmath>
#include <cstdlib>

class HeadlessClientTest : public QObject {
    Q_OBJECT

  private slots:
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
