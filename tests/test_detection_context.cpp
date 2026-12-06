#include "Detection/application/anomaly_processing.h"
#include "Detection/application/detector_training.h"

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
    int referenceWindow() const override { return 20; }
    bool saveTcpCorrection(const TcpCorrection &correction) override {
        corrections.append(correction.states);
        return true;
    }
    std::optional<QString> saveFlowCorrection(const FlowObservation &, int) override { return {}; }
    std::optional<QString> saveDetectorFeedback(DetectorId, const QByteArray &) override { return {}; }
    void reloadFlowModel() override {}

    std::optional<TcpObservation> tcp;
    std::optional<FlowObservation> flow;
    QList<QByteArray> corrections;
};

class TestFlowTrainingPort final : public FlowTrainingPort {
  public:
    void recordFlow(std::optional<int> label) override { flowLabel = label; }
    std::size_t maximumFlowTrainingRecords() const override { return 2; }
    detection::FlowTrainingBatch takeFlowTraining() override {
        return {{{{{17, 2, 0, 0, 100, 0, 3, 0, 12}, 9}, 42}}, false};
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
        processing.processTcp({40., false}, 1);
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
        processing.processTcp({40, true}, 1, observeScore, observeAlert);
        QVERIFY(!alert);

        score.anomaly = 40;
        port.tcp = score;
        processing.processTcp({40, true}, 1, observeScore, observeAlert);
        QCOMPARE(observed, (QList<double>{39, 40}));
        QVERIFY(alert);
        using Status = AnomalyProcessing::CorrectionStatus;
        QCOMPARE(processing.prepareCorrection(*alert).status, Status::Prepared);
        processing.finishCorrection(false);
        QCOMPARE(processing.prepareCorrection(*alert).status, Status::Prepared);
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
        QCOMPARE(port.savedFlow.front().features.values.at(8), 12.);
        QCOMPARE(port.savedFlow.front().label, 42.);
        port.saveError.reset();
        QVERIFY(!training.save(true));
        QVERIFY(port.appended);
        QCOMPARE(port.savedFlow.size(), std::size_t(1));
    }
};

QTEST_GUILESS_MAIN(DetectionContextTest)
#include "test_detection_context.moc"
