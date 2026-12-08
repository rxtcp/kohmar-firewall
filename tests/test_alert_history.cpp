#include "Detection/application/detector_registry.h"
#include "Detection/domain/alert_history.h"
#include "Detection/domain/detection_input.h"
#include "Detection/domain/training_state.h"

#include <QtTest>
#include <limits>

namespace {
DetectorScore pstScore(const TcpObservation &result, DetectorPolicy policy,
                       detection::TcpReactionPorts ports) {
    return {DetectorId::Pst,
            detection::ReactionSource::Tcp,
            {result.anomaly, {}, detection::reactionTarget(result, ports)},
            policy,
            result};
}

DetectorScore somScore(const FlowObservation &result, DetectorPolicy policy) {
    const auto winner = result.winner >= 0 ? std::optional{result.winner} : std::nullopt;
    return {DetectorId::Som,
            detection::ReactionSource::Flow,
            {result.anomaly, winner, detection::reactionTarget(result)},
            policy,
            result};
}
} // namespace

class AlertHistoryTest : public QObject {
    Q_OBJECT

  private slots:
    void nonFiniteScoresAndThresholdsCannotRegisterAnAlert() {
        AlertHistory history;
        const auto now = QTime(12, 0);
        const auto infinity = std::numeric_limits<double>::infinity();
        const auto nan = std::numeric_limits<double>::quiet_NaN();
        const auto observation = [&](double score, double threshold) {
            TcpObservation tcp{};
            tcp.anomaly = score;
            return pstScore(tcp, {threshold, true}, detection::TcpReactionPorts::Any);
        };
        QVERIFY(!history.observe(observation(nan, 40.), now));
        QVERIFY(!history.observe(observation(infinity, 40.), now));
        QVERIFY(!history.observe(observation(100., infinity), now));
        QVERIFY(!history.observe(observation(100., -infinity), now));
        QVERIFY(!history.observe(observation(100., nan), now));
        QVERIFY(history.observe(observation(40., 40.), now));
    }

    void registrationPublishesConfiguredScoreAndIndependentCapabilities() {
        const DetectorId detector{42};
        const detection::ReactionTarget target{detection::ReactionDirection::Input, 123, 456, {}, 80,
                                               detection::ReactionProtocol::Tcp};
        DetectorScorers scorers;
        const DetectorScorers::Additional scoring{
            detector, DetectorScorers::ExtensionTcp{[target](const TcpSequence &) {
                return DetectorOutput{42., {}, target, QByteArray("evidence")};
            }},
            DetectorPolicy{40., true}, [](const QByteArray &) -> std::optional<QString> { return {}; }};
        QVERIFY(scorers.registerDetector(scoring));
        QVERIFY(!scorers.registerDetector(scoring));
        std::optional<DetectorScore> observed;
        scorers.scoreAdditional(TcpSequence{"12", 0, detection::TcpPredictor::Http},
                                [&](DetectorScore result) { observed = std::move(result); });
        QVERIFY(observed);
        QCOMPARE(observed->detector, detector);
        QCOMPARE(observed->output.score, 42.);
        QCOMPARE(observed->policy.threshold, std::optional{40.});
        QVERIFY(observed->policy.automaticReaction);
        QVERIFY(!observed->output.winner);
        QVERIFY(observed->output.target);
        QCOMPARE(observed->output.target->destinationPort, std::optional<quint16>(80));
        QCOMPARE(observed->output.feedback, std::optional{QByteArray("evidence")});

        const detection::Settings settings{3,     43, detection::TcpReactionPorts::Destination, true, 20, 72,
                                           false, {}};
        QCOMPARE(settings.pstPolicy().threshold, std::optional{43.});
        QVERIFY(settings.pstPolicy().automaticReaction);
        QCOMPARE(settings.somPolicy().threshold, std::optional{72.});
        QVERIFY(!settings.somPolicy().automaticReaction);
    }

    void alertUsesTheTimestampProvidedByTheCaller() {
        AlertHistory history;
        const QTime observedAt(3, 17, 26, 417);
        const auto added =
            history.observe(pstScore({}, {0., false}, detection::TcpReactionPorts::Any), observedAt);
        QVERIFY(added);
        QCOMPARE(history.find(added->id)->time, observedAt);
    }

    void thresholdAndEvictionApplyIndependentlyToEachDetector() {
        AlertHistory history;
        TcpObservation tcp{};
        tcp.anomaly = 39.;
        QVERIFY(
            !history.observe(pstScore(tcp, {40., false}, detection::TcpReactionPorts::Any), QTime(12, 0)));
        tcp.anomaly = 40.;
        const auto oldest =
            history.observe(pstScore(tcp, {40., false}, detection::TcpReactionPorts::Any), QTime(12, 0));
        QVERIFY(oldest);
        FlowObservation flow{};
        flow.anomaly = 60.;
        flow.winner = 13;
        flow.modelVersion = static_cast<FlowModelVersion>(2);
        const auto other = history.observe(somScore(flow, {40., false}), QTime(12, 0));
        QVERIFY(other);
        QVERIFY(oldest->id != other->id);
        for (int count = 1; count < AlertHistory::limit; ++count)
            QVERIFY(
                history.observe(pstScore(tcp, {40., false}, detection::TcpReactionPorts::Any), QTime(12, 0)));
        const auto newest =
            history.observe(pstScore(tcp, {40., false}, detection::TcpReactionPorts::Any), QTime(12, 0));
        QVERIFY(newest);
        QCOMPARE(newest->evicted, std::optional{oldest->id});
        QVERIFY(!history.find(oldest->id));
        QCOMPARE(history.find(other->id)->result.output.winner, std::optional{flow.winner});
        QCOMPARE(std::get<FlowObservation>(history.find(other->id)->result.detail).modelVersion,
                 flow.modelVersion);
    }

    void retryKeepsSavedCorrectionUntilTheAlertIsRemoved() {
        using Start = AlertHistory::CorrectionStart;
        using Phase = AlertHistory::CorrectionPhase;
        AlertHistory history;
        const auto added =
            history.observe(pstScore({}, {0., false}, detection::TcpReactionPorts::Any), QTime(12, 0));
        QVERIFY(added);
        QCOMPARE(history.startCorrection(added->id), Start::Started);
        const auto original = history.correctionWork(FlowModelVersion::Unknown);
        QVERIFY(original && std::holds_alternative<TcpCorrection>(*original));
        QVERIFY(history.tcpCorrectionPending());
        QVERIFY(!history.flowCorrectionPending());
        QCOMPARE(history.startCorrection(added->id), Start::Busy);
        history.finishCorrection(false);
        QCOMPARE(history.find(added->id)->correction, Phase::Open);

        QCOMPARE(history.startCorrection(added->id), Start::Started);
        history.markCorrectionSaved();
        history.finishCorrection(false);
        QCOMPARE(history.find(added->id)->correction, Phase::Saved);
        QCOMPARE(history.startCorrection(added->id), Start::Started);
        const auto retry = history.correctionWork(FlowModelVersion::Unknown);
        QVERIFY(retry && std::get_if<AlertHistory::CorrectionRecorded>(&*retry));
        QCOMPARE(std::get<AlertHistory::CorrectionRecorded>(*retry),
                 AlertHistory::CorrectionRecorded::AlreadySaved);
        history.finishCorrection(true);
        QCOMPARE(history.startCorrection(added->id), Start::Unavailable);
        QVERIFY(!history.correctionPending());
    }

    void somKeepsTheVersionOfTheLastTrainedModelWhenReplacementFails() {
        detection::FlowModelLifecycle lifecycle;
        QVERIFY(lifecycle.install(false));
        const auto fallback = lifecycle.version();
        QVERIFY(fallback != FlowModelVersion::Unknown);
        QVERIFY(lifecycle.install(true));
        const auto trained = lifecycle.version();
        QVERIFY(trained != fallback);
        QVERIFY(!lifecycle.install(false));
        QCOMPARE(lifecycle.version(), trained);
    }
};

QTEST_APPLESS_MAIN(AlertHistoryTest)
#include "test_alert_history.moc"
