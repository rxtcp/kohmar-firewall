#include "Detection/application/anomaly_processing.h"
#include "Detection/application/detector_training.h"
#include "Detection/application/detector_registry.h"

#include <QtTest>

namespace {
class TestAlertPort final : public AlertProcessingPort {
  public:
    std::optional<DetectorScore> takeTcpScore(DetectorPolicy settings, detection::TcpReactionPorts) override {
        const auto result = std::exchange(tcp, std::nullopt);
        if (!result)
            return std::nullopt;
        return DetectorScore{
            DetectorId::Pst, detection::ReactionSource::Tcp, {result->anomaly}, settings, *result};
    }
    std::optional<DetectorScore> takeFlowScore(DetectorPolicy settings) override {
        const auto result = std::exchange(flow, std::nullopt);
        if (!result)
            return std::nullopt;
        return DetectorScore{DetectorId::Som,
                             detection::ReactionSource::Flow,
                             {result->anomaly, result->winner},
                             settings,
                             *result};
    }
    std::optional<DetectorScore> takeDetectorScore() override { return {}; }
    FlowModelVersion flowVersion() override { return FlowModelVersion::Unknown; }
    detection::FeedbackFailure saveTcpCorrection(const TcpCorrection &correction) override {
        corrections.append(correction.states);
        return std::nullopt;
    }
    detection::FeedbackFailure saveFlowCorrection(const FlowObservation &) override { return {}; }
    detection::FeedbackFailure saveDetectorFeedback(DetectorId, const QByteArray &) override { return {}; }
    detection::FlowModelReload reloadFlowModel() override { return {FlowModelVersion::Unknown, {}}; }

    std::optional<TcpObservation> tcp;
    std::optional<FlowObservation> flow;
    QList<QByteArray> corrections;
};

class TestFlowTrainingPort final : public FlowTrainingPort {
  public:
    void recordFlow(std::optional<int> label) override { flowLabel = label; }
    std::size_t maximumFlowTrainingRecords() const override { return 2; }
    detection::FlowTrainingBatch takeFlowTraining() override {
        return {{{{{17, 2, 0, 0, 100, 0, 3, 0, 12}, FlowFeatures::Layout::WithPacketRate}, 42}}, false};
    }
    void clearFlowTraining() override {}
    std::optional<QString> saveFlowTraining(const std::vector<detection::FlowTrainingRecord> &records,
                                            bool append) override {
        savedFlow = records;
        appended = append;
        return saveError;
    }

    std::optional<int> flowLabel;
    std::vector<detection::FlowTrainingRecord> savedFlow;
    std::optional<QString> saveError;
    bool appended = false;
};
} // namespace

class DetectionContextTest : public QObject {
    Q_OBJECT

  private slots:
    void settingsRejectEachInvalidRangeAndAcceptTheBoundaries() {
        using detection::Settings;
        const Settings original{
            2, 6, detection::TcpReactionPorts::Any, false, 20, 0, false, {{20, 1, .01}, 0.}};
        QVERIFY(original.valid(6, 20, 300));
        const Settings maximum{
            6, 100, detection::TcpReactionPorts::Destination, true, 300, 100, true, {{1000, 99, 1.}, 99.99}};
        QVERIFY(maximum.valid(6, 20, 300));
        const struct {
            const char *name;
            void (*makeInvalid)(Settings &);
        } settings[]{
            {"TCP depth", [](Settings &s) { s.tcpDepth = 1; }},
            {"TCP threshold", [](Settings &s) { s.tcpThreshold = 101; }},
            {"reaction ports",
             [](Settings &s) { s.tcpDropPorts = static_cast<detection::TcpReactionPorts>(0); }},
            {"flow window", [](Settings &s) { s.flowWindow = 301; }},
            {"flow threshold", [](Settings &s) { s.flowThreshold = -1; }},
            {"feedback", [](Settings &s) { s.training.tcpFeedback = 100.; }},
            {"training iterations", [](Settings &s) { s.training.somIterations = 19; }},
            {"training radius", [](Settings &s) { s.training.somRadius = 100; }},
            {"training rate", [](Settings &s) { s.training.somRate = 0.; }},
        };
        for (const auto &[name, makeInvalid] : settings) {
            auto requested = original;
            makeInvalid(requested);
            QVERIFY2(!requested.valid(6, 20, 300), name);
        }
        auto requested = original.training;
        requested.somRadius = 2;
        QVERIFY(detection::FlowModelLifecycle::rebuildRequired(original.training, requested, false, false));
        requested = original.training;
        requested.somRate = .02;
        QVERIFY(detection::FlowModelLifecycle::rebuildRequired(original.training, requested, false, false));
    }

    void extensionRegistrationRejectsReservedIdentifiersAndMissingScorers() {
        DetectorScorers scorers;
        int observations = 0;
        DetectorScorers::ExtensionTcp scorer = [](const TcpSequence &) -> std::optional<DetectorOutput> {
            return std::nullopt;
        };
        for (auto id : {DetectorId{}, DetectorId::Pst, DetectorId::Som})
            QVERIFY(!scorers.registerDetector({id, scorer}));
        const DetectorId id{98};
        QVERIFY(!scorers.registerDetector({id, DetectorScorers::ExtensionFlow{}}));
        QVERIFY(!scorers.find(id));
        QVERIFY(scorers.registerDetector({id, scorer}));
        QVERIFY(!scorers.registerDetector({id, scorer}));
        scorers.scoreAdditional(TcpSequence{}, [&](const DetectorScore &) { ++observations; });
        QCOMPARE(observations, 0);
    }

    void bothNativeDetectorsPublishToTheCommonObservers() {
        TestAlertPort port;
        QList<DetectorScore> scores;
        QList<AnomalyProcessing::DetectorAlert> alerts;
        AnomalyProcessing processing(
            port, nullptr,
            {
                [&](const DetectorScore &score) { scores.append(score); },
                [&](const AnomalyProcessing::DetectorAlert &alert) { alerts.append(alert); },
            });
        TcpObservation tcp;
        tcp.anomaly = 39.;
        port.tcp = tcp;
        processing.processTcp({40., false}, detection::TcpReactionPorts::Any);
        FlowObservation som;
        som.anomaly = 40.;
        som.winner = 8;
        port.flow = som;
        processing.processFlow({40., false});

        QCOMPARE(scores.size(), 2);
        QCOMPARE(scores.front().detector, DetectorId::Pst);
        QCOMPARE(scores.front().output.score, 39.);
        QCOMPARE(scores.back().detector, DetectorId::Som);
        QCOMPARE(scores.back().output.winner, std::optional{8});
        QCOMPARE(alerts.size(), 1);
        QCOMPARE(alerts.front().alert.result.detector, DetectorId::Som);
        QVERIFY(processing.history().forDetector(DetectorId::Pst).empty());
        QCOMPARE(processing.history().forDetector(DetectorId::Som).front().id, alerts.front().history.id);
    }

    void thresholdAndCorrectionUseTheDetectionPort() {
        TestAlertPort port;
        AnomalyProcessing processing(port);
        TcpObservation score;
        score.anomaly = 39;
        score.states = "122";
        port.tcp = score;
        QList<double> observed;
        std::optional<AlertId> alert;
        const auto observeScore = [&](double value) { observed.append(value); };
        const auto observeAlert = [&](const auto &value) { alert = value.alert.history.id; };
        processing.processTcp({40, true}, detection::TcpReactionPorts::Any, observeScore, observeAlert);
        QVERIFY(!alert);

        score.anomaly = 40;
        port.tcp = score;
        processing.processTcp({40, true}, detection::TcpReactionPorts::Any, observeScore, observeAlert);
        QCOMPARE(observed, (QList<double>{39, 40}));
        QVERIFY(alert);
        using Status = AnomalyProcessing::CorrectionStatus;
        std::optional<Status> status;
        const auto finished = [&](const auto &result) { status = result.status; };
        processing.prepareCorrection(*alert, finished);
        QTRY_COMPARE(status, std::optional{Status::Prepared});
        processing.finishCorrection(false);
        status.reset();
        processing.prepareCorrection(*alert, finished);
        QTRY_COMPARE(status, std::optional{Status::Prepared});
        processing.finishCorrection(true);
        QCOMPARE(port.corrections, QList<QByteArray>{"122"});
        QVERIFY(!processing.history().find(*alert));
    }

    void recordedSamplesSurviveAFailedSaveAndCanBeSavedAgain() {
        TestFlowTrainingPort port;
        FlowTraining training(port);
        training.start(42);
        QCOMPARE(port.flowLabel, std::optional{42});
        QVERIFY(!training.stop());
        QVERIFY(!port.flowLabel);
        port.saveError = "save failed";
        QCOMPARE(training.save(false), port.saveError);
        QCOMPARE(port.savedFlow.size(), std::size_t(1));
        QCOMPARE(port.savedFlow.front().features.coefficients()[8], 12.);
        QCOMPARE(port.savedFlow.front().label, 42.);
        port.saveError.reset();
        QVERIFY(!training.save(true));
        QVERIFY(port.appended);
        QCOMPARE(port.savedFlow.size(), std::size_t(1));
    }
};

QTEST_GUILESS_MAIN(DetectionContextTest)
#include "test_detection_context.moc"
