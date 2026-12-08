#include "SOM/selforganizedmap.h"
#include "SOM/som_sample_file.h"
#include "temporary_files.h"

#include <QtTest>
#include <QLockFile>
#include <QScopeGuard>
#include <climits>
#include <cmath>
#include <cstdlib>
#include <limits>

static_assert(std::is_same_v<decltype(std::declval<const SelfOrganizedMap &>().cell(0, 0)), const SomCell *>);

class SomTest : public QObject {
    Q_OBJECT

private slots:
  void trainingOverTheWorkBudgetKeepsTheMap() {
      SelfOrganizedMap map(1, 1, 1, std::numeric_limits<int>::max(), 1., 1., .1);
      const auto initial = map.cell(0, 0)->coefficient(0);
      SomTrainingSample sample(1);
      QList<SomTrainingSample> records;
      for (int i = 0; i < 12; ++i)
          records.append(sample);
      QVERIFY(!map.learn(records));
      QCOMPARE(map.cell(0, 0)->coefficient(0), initial);
  }

    void preciseTrainingVectorsRetainIndependentLabels() {
        SelfOrganizedMap map(1, 2, 1);
        SomTrainingSample normal(1), unusual(1);
        normal.setCoefficient(0, 1.);
        unusual.setCoefficient(0, 1.0000001);
        unusual.setAnomaly(85.);
        QList<SomTrainingSample> samples{normal, unusual};
        map.learn(samples);
        QCOMPARE(map.score(normal).value().anomaly, 0.);
        QCOMPARE(map.score(unusual).value().anomaly, 85.);
    }
    void init() { std::srand(1729); }

    void protocolPercentageCanOutweighAModerateDifferenceInPacketLength() {
        SelfOrganizedMap map(1, 2, 2, 1, 1, 1, .1, {2000., 100.});
        const double sameSize[]{512., 0.};
        const double sameProtocol[]{912., 100.};
        QVERIFY(map.editCell(0, 0)->setCoefficients(sameSize));
        QVERIFY(map.editCell(0, 1)->setCoefficients(sameProtocol));
        SomTrainingSample input(2);
        input.setCoefficient(0, 512.);
        input.setCoefficient(1, 100.);
        const auto winner = map.recognize(input);
        QVERIFY(winner);
        QCOMPARE(winner->index, 1);
        QVERIFY(std::abs(winner->distance - .2) < 1e-12);
    }

    void neuronStartsWithSeededCoefficientsAndZeroAnomaly() {
        const double expected = double(std::rand()) / RAND_MAX;
        std::srand(1729);
        SomCell scalar(1);
        QCOMPARE(scalar.getDimension(), 1);
        QCOMPARE(scalar.coefficient(0), expected);
        QCOMPARE(scalar.getAnomaly(), 0.);
        QCOMPARE(scalar.coefficient(1), 0.);
        QVERIFY(!scalar.setCoefficient(1, 3.));
        double values[] = {.2, .4};
        double scalarValue[]{.2};
        QVERIFY(scalar.setCoefficients(scalarValue));
        QVERIFY(!scalar.setCoefficients(values));
        QVERIFY(!scalar.setCoefficients({}));
        QCOMPARE(scalar.coefficient(0), .2);
        QVERIFY(!scalar.setCoefficient(-1, 0.));
        QCOMPARE(scalar.coefficient(-1), 0.);
        scalar.setAnomaly(65.);
        QCOMPARE(scalar.getAnomaly(), 65.);

        SomCell vector(2);
        QVERIFY(vector.setCoefficient(0, .8));
        QVERIFY(vector.setCoefficients(values));
        QCOMPARE(vector.coefficient(0), .2);
        QCOMPARE(vector.coefficient(1), .4);
    }

    void sampleReaderUsesRequestedFileAndPreservesOrder() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeFile("flow.samples", "1\n99 9\n"));
        QVERIFY(writeFile("different.samples", "2\n25 .1 .2\n80 .3 .4\n"));
        const auto samples = loadSomSamples("different.samples");
        QCOMPARE(samples.size(), 2);
        QCOMPARE(samples.at(0).getDimension(), 2);
        QCOMPARE(samples.at(0).getAnomaly(), 25.);
        QCOMPARE(samples.at(0).coefficient(1), .2);
        QCOMPARE(samples.at(1).getAnomaly(), 80.);
        QCOMPARE(samples.at(1).coefficient(0), .3);
    }

    void missingFlowSamplesReportsTheFileAndReturnsAnEmptyList() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QString error;
        QVERIFY(loadSomSamples("missing.samples", &error).isEmpty());
        QVERIFY(error.contains("missing.samples"));
    }

    void truncatedTrainingRecordRejectsTheFile() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeFile("flow.samples", "2\n25 1 2\n80 3\n"));
        auto samples = loadSomSamples("flow.samples");
        const int count = samples.size();

        QCOMPARE(count, 0);
    }

    void trafficTrainingFileRejectsImpossibleFeaturesAndCanRoundTripWindow250() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QString error;
        QVERIFY(writeFile("flow.samples", "8\n#window 20\n0 28 1 101 0 0 100 20 0\n"));
        QVERIFY(loadSomSamples("flow.samples", &error).isEmpty());
        QVERIFY(!error.isEmpty());
        SomTrainingSample value(8);
        value.setCoefficient(0, 28);
        value.setCoefficient(1, 1);
        value.setCoefficient(5, 100);
        value.setCoefficient(6, 250);
        QVERIFY(saveSomSamples("flow.samples", {value}, 250, false, false, error));
        int window = 0;
        const auto loaded = loadSomSamples("flow.samples", &error, &window);
        QCOMPARE(window, 250);
        QCOMPARE(loaded.size(), 1);
        QCOMPARE(loaded.first().coefficient(6), 250.);

        value.setCoefficient(6, 251.);
        QVERIFY(!saveSomSamples("flow.samples", {value}, 250, false, false, error));
    }

    void invalidTrainingMetadataAndFeaturesRejectTheWholeFile_data() {
        QTest::addColumn<QByteArray>("input");
        QTest::newRow("missing-dimension") << QByteArray();
        QTest::newRow("missing-reference-window") << QByteArray("9\n#window\n");
        QTest::newRow("missing-label") << QByteArray("1\nlabel\n");
        QTest::newRow("noninteger-dimension") << QByteArray("8x\n");
        QTest::newRow("overlong-dimension") << QByteArray(33, '1');
        QTest::newRow("zero-dimension") << QByteArray("0\n");
        QTest::newRow("excessive-dimension") << QByteArray("1025\n");
        QTest::newRow("unknown-metadata") << QByteArray("8\n#unknown 20\n");
        QTest::newRow("partial-window") << QByteArray("8\n#window 20x\n");
        QTest::newRow("zero-window") << QByteArray("8\n#window 0\n");
        QTest::newRow("excessive-window") << QByteArray("8\n#window 301\n");
        QTest::newRow("no-samples") << QByteArray("9\n#window 20\n");
        QTest::newRow("negative-label") << QByteArray("1\n-1 0\n");
        QTest::newRow("oversized-label") << QByteArray("1\n101 0\n");
        QTest::newRow("nonfinite-coordinate") << QByteArray("1\n0 0\n0 inf\n");
        QTest::newRow("negative-coordinate") << QByteArray("8\n0 28 -1 0 0 0 100 1 0\n");
        QTest::newRow("oversized-packet") << QByteArray("9\n0 65536 1 0 0 0 100 0 0 1\n");
        QTest::newRow("too-many-sources") << QByteArray("8\n0 28 301 0 0 0 100 1 0\n");
        QTest::newRow("activity-percentage") << QByteArray("8\n0 28 1 0 101 0 100 1 0\n");
        QTest::newRow("udp-percentage") << QByteArray("8\n0 28 1 0 0 0 101 1 0\n");
        QTest::newRow("protocol-total") << QByteArray("8\n0 28 1 80 0 0 21 1 0\n");
        QTest::newRow("too-many-new-connections") << QByteArray("8\n#window 20\n0 28 1 0 0 21 100 1 0\n");
        QTest::newRow("packet-count-total") << QByteArray("8\n#window 20\n0 28 1 0 0 0 100 20 1\n");
        QTest::newRow("negative-rate") << QByteArray("9\n0 28 1 0 0 0 100 1 0 -1\n");
    }

    void invalidTrainingMetadataAndFeaturesRejectTheWholeFile() {
        QFETCH(QByteArray, input);
        QTemporaryDir directory;
        const auto path = directory.filePath("invalid.samples");
        QVERIFY(writeFile(path, input));
        int window = 20;
        QString error;
        const auto samples = loadSomSamples(path, &error, &window);
        const auto count = samples.size();

        QCOMPARE(count, 0);
        QCOMPARE(window, 0);
        QVERIFY(error.contains(path));
    }

    void measuredHighPacketRatesRemainDistinctInTrainingFiles() {
        QTemporaryDir directory;
        const auto path = directory.filePath("flow.samples");
        QVERIFY(writeFile(path, "9\n#window 20\n0 512 1 0 0 0 100 0 0 20000\n"
                                "85 512 1 0 0 0 100 0 0 80000\n"));
        QString error;
        const auto samples = loadSomSamples(path, &error);
        QVERIFY(error.isEmpty());
        QCOMPARE(samples.size(), 2);
        QCOMPARE(samples.first().coefficient(8), 20000.);
        QCOMPARE(samples.last().coefficient(8), 80000.);
    }

    void oversizedTrainingSetFailsAsAWhole() {
        QTemporaryDir directory;
        const auto path = directory.filePath("flow.samples");
        QVERIFY(writeFile(
            path, "1\n" + QByteArray("0 1\n").repeated(SomTrainingSample::maximumTrainingRecords + 1)));
        QString error;
        const auto samples = loadSomSamples(path, &error);
        const auto count = samples.size();

        QCOMPARE(count, 0);
        QVERIFY(error.contains("limit"));
    }

    void legacyTrainingFileCanAcquireAReferenceWindowOnAppend() {
        QTemporaryDir directory;
        const auto path = directory.filePath("flow.samples");
        QVERIFY(writeFile(path, "8\n85 28 1 0 0 0 100 20 0\n"));
        SomTrainingSample sample(8);
        const double values[]{40., 1., 0., 0., 0., 0., 20., 0.};
        QVERIFY(!sample.setCoefficients({}));
        QVERIFY(!sample.setCoefficients(std::span(values).first(7)));
        QVERIFY(sample.setCoefficients(values));
        QString error;
        QVERIFY(saveSomSamples(path, {sample}, 20, true, false, error));
        int window = 0;
        const auto loaded = loadSomSamples(path, &error, &window);
        QCOMPARE(window, 20);
        QCOMPARE(loaded.size(), 2);
        QCOMPARE(loaded.first().getAnomaly(), 85.);
        QCOMPARE(loaded.first().coefficient(6), 20.);
        QCOMPARE(loaded.last().coefficient(0), 40.);
    }

    void sampleFileAndAppendBudgetsPreserveTrainingOnFailure() {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto path = directory.filePath("bounded.samples");
        const auto valid = "1\n" + QByteArray("0 1\n").repeated(SomTrainingSample::maximumTrainingRecords);
        QVERIFY(writeFile(path, valid));
        QString error;
        QVERIFY(!saveSomSamples(path, {SomTrainingSample(1)}, 0, true, false, error));
        QVERIFY(error.contains("record limit"));
        QCOMPARE(readFile(path), valid);

        QFile large(path);
        QVERIFY(large.open(QIODevice::WriteOnly));
        QVERIFY(large.resize(64 * 1024 * 1024 + 1));
        large.close();
        QVERIFY(loadSomSamples(path, &error).isEmpty());
        QVERIFY(error.contains("64 MiB"));
        QVERIFY(!saveSomSamples(path, {SomTrainingSample(1)}, 0, true, false, error));
        QCOMPARE(QFileInfo(path).size(), qint64(64 * 1024 * 1024 + 1));
    }

    void rejectedTrainingSavesLeaveThePreviousFileReadable() {
        QTemporaryDir directory;
        const auto path = directory.filePath("flow.samples");
        SomTrainingSample value(8), other(9), invalidLabel(8);
        invalidLabel.setAnomaly(101);
        QString error;
        QVERIFY(saveSomSamples(path, {value}, 20, false, false, error));
        const auto original = readFile(path);
        QVERIFY(!saveSomSamples(path, {}, 20, false, false, error));
        QVERIFY(!saveSomSamples(path, {value}, -1, false, false, error));
        QVERIFY(!saveSomSamples(path, {value}, 301, false, false, error));
        QVERIFY(!saveSomSamples(path, {SomTrainingSample(0)}, 20, false, false, error));
        QVERIFY(!saveSomSamples(path, {value, SomTrainingSample(0)}, 20, false, false, error));
        QVERIFY(!saveSomSamples(path, {value, other}, 20, false, false, error));
        QVERIFY(!saveSomSamples(path, {invalidLabel}, 20, false, false, error));
        QVERIFY(!saveSomSamples(path, {other}, 20, true, false, error));
        QVERIFY(!saveSomSamples(path, {value}, 40, true, false, error));
        QLockFile concurrentWriter(path + ".lock");
        QVERIFY(concurrentWriter.tryLock(0));
        QVERIFY(!saveSomSamples(path, {value}, 20, true, false, error));
        QVERIFY(!error.isEmpty());
        QCOMPARE(readFile(path), original);
    }

    void appendCreatesAHeaderAndPreservesCompatibleRecords() {
        QTemporaryDir directory;
        const auto path = directory.filePath("training.samples");
        SomTrainingSample sample(1);
        sample.setAnomaly(85.);
        sample.setCoefficient(0, 7.);
        QString error;
        QVERIFY(saveSomSamples(path, {sample}, 0, true, false, error));
        QVERIFY(saveSomSamples(path, {sample}, 0, true, true, error));
        auto loaded = loadSomSamples(path, &error);
        QCOMPARE(loaded.size(), 2);
        QCOMPARE(loaded.first().getAnomaly(), 85.);
        QCOMPARE(loaded.last().getAnomaly(), 0.);
        QCOMPARE(loaded.last().coefficient(0), 7.);

        const auto empty = directory.filePath("empty.samples");
        QVERIFY(writeFile(empty, {}));
        QVERIFY(saveSomSamples(empty, {sample}, 0, true, false, error));
        QCOMPARE(readFile(empty), QByteArray("1\n\n85\n7\n\n"));
        QVERIFY(!saveSomSamples(directory.path(), {sample}, 0, false, false, error));
        QVERIFY(!error.isEmpty());
    }

    void trainingFilePreservesFractionalFeaturesAcrossRestart() {
        QTemporaryDir directory;
        const auto path = directory.filePath("flow.samples");
        SomTrainingSample value(9);
        value.setCoefficient(0, 1000. / 3.);
        value.setCoefficient(1, 2.);
        value.setCoefficient(5, 100. / 3.);
        value.setCoefficient(8, 24. / 7.);
        QString error;
        QVERIFY(saveSomSamples(path, {value}, 20, false, false, error));
        int window = 0;
        const auto samples = loadSomSamples(path, &error, &window);
        const auto count = samples.size();
        QCOMPARE(count, 1);
        const auto &read = samples.first();
        QCOMPARE(window, 20);
        QCOMPARE(read.coefficient(0), value.coefficient(0));
        QCOMPARE(read.coefficient(5), value.coefficient(5));
        QCOMPARE(read.coefficient(8), value.coefficient(8));
    }

    void dimensionAndTrainingParametersAreValidatedAtTheMapBoundary() {
        SelfOrganizedMap map(1, 2, 2);
        SomTrainingSample missing(1), extra(3);
        QVERIFY(!map.recognize(missing));
        QVERIFY(!map.recognize(extra));
        QVERIFY(!map.score(missing));
        QVERIFY_EXCEPTION_THROWN(SelfOrganizedMap(1, 1, 2, 5, 1., 0., .1), std::invalid_argument);
        QVERIFY_EXCEPTION_THROWN(SelfOrganizedMap(1, 1, 2, 5, 1., 1., 1.1), std::invalid_argument);
        QVERIFY_EXCEPTION_THROWN(SelfOrganizedMap(0, 1, 2), std::invalid_argument);
        QVERIFY_EXCEPTION_THROWN(SelfOrganizedMap(1, 0, 2), std::invalid_argument);
        QVERIFY_EXCEPTION_THROWN(SelfOrganizedMap(INT_MAX, 2, 2), std::invalid_argument);
        QVERIFY_EXCEPTION_THROWN(SelfOrganizedMap(1, 1, 0), std::invalid_argument);
        QVERIFY_EXCEPTION_THROWN(SelfOrganizedMap(1, 1, 1025), std::invalid_argument);
        QVERIFY_EXCEPTION_THROWN(SelfOrganizedMap(1, 1, 2, 0), std::invalid_argument);
        QVERIFY_EXCEPTION_THROWN(SelfOrganizedMap(1, 1, 2, 5, -1), std::invalid_argument);
        QVERIFY_EXCEPTION_THROWN(SelfOrganizedMap(1, 1, 2, 5, 1, 1, 0), std::invalid_argument);
        QVERIFY_EXCEPTION_THROWN(SelfOrganizedMap(1, 1, 2, 5, 1, 1, .1, {1}), std::invalid_argument);
        QVERIFY_EXCEPTION_THROWN(SelfOrganizedMap(1, 1, 2, 5, 1, 1, .1, {1, 0}), std::invalid_argument);
        QVERIFY(!map.cell(0, 2));
        QVERIFY(!map.cell(1, 0));
        QVERIFY(!map.cell(-1, 0));
        QVERIFY(!map.cell(0, -1));
    }

    void invalidTrainingVectorsLeaveTheMapUntouched() {
        SelfOrganizedMap map(1, 1, 2);
        const auto initial = map.cell(0, 0)->coefficient(0);
        SomTrainingSample invalid(2), wrongDimension(1);
        invalid.setCoefficient(0, std::numeric_limits<double>::quiet_NaN());
        QList<SomTrainingSample> samples{SomTrainingSample(0), wrongDimension, invalid};
        map.learn({});
        map.learn(samples);
        QCOMPARE(map.cell(0, 0)->coefficient(0), initial);
        QVERIFY(!map.recognize(invalid));
    }

    void creatingAndRecognizingSamplesDoesNotChangeTheNextMap() {
        SomTrainingSample training(2);
        training.setCoefficient(0, .4);
        training.setCoefficient(1, .6);
        QList<SomTrainingSample> samples{training};
        SelfOrganizedMap first(2, 2, 2);
        first.learn(samples);
        for (int i = 0; i < 13; ++i) {
            std::rand();
            SomTrainingSample unrelated(2);
            first.recognize(unrelated);
        }
        SelfOrganizedMap second(2, 2, 2);
        second.learn(samples);
        for (int row = 0; row < 2; ++row)
            for (int column = 0; column < 2; ++column)
                for (int feature = 0; feature < 2; ++feature)
                    QCOMPARE(first.cell(row, column)->coefficient(feature),
                             second.cell(row, column)->coefficient(feature));
    }

    void winnerUsesFractionalDistances() {
        SelfOrganizedMap map(1, 3, 1);
        QCOMPARE(map.getN(), 1);
        QCOMPARE(map.getM(), 3);
        SomTrainingSample sample(1);
        sample.setCoefficient(0, 0.);
        map.editCell(0, 0)->setCoefficient(0, .9);
        map.editCell(0, 1)->setCoefficient(0, .4);
        map.editCell(0, 2)->setCoefficient(0, .1);
        QCOMPARE(map.recognize(sample).value().index, 2);

        map.editCell(0, 0)->setCoefficient(0, .1);
        QCOMPARE(map.recognize(sample).value().index, 0);
    }

    void trainingDecaysTheLearningRateAcrossIterations() {
        SelfOrganizedMap map(1, 1, 1, 3, 0., 1., .8);
        SomTrainingSample sample(1);
        sample.setCoefficient(0, 1.);
        map.editCell(0, 0)->setCoefficient(0, 0.);
        QList<SomTrainingSample> samples{sample};
        map.learn(samples);
        const double expected = 1. - (1. - .8) * (1. - .4) * (1. - .2);
        QVERIFY(std::abs(map.cell(0, 0)->coefficient(0) - expected) < 1e-12);
    }

    void trainingShrinksTheNeighborhoodAcrossIterations() {
        SelfOrganizedMap map(1, 4, 1, 3, 3., 10., .5);
        SomTrainingSample sample(1);
        sample.setCoefficient(0, 0.);
        map.editCell(0, 0)->setCoefficient(0, 0.);
        for (int column = 1; column < 4; ++column)
            map.editCell(0, column)->setCoefficient(0, 2.);
        QList<SomTrainingSample> samples{sample};
        map.learn(samples);
        // The last neuron is inside the radius only during the first pass.
        const double expected = 2. * (1. - .5 * std::exp(-9. / 100.));
        QVERIFY(std::abs(map.cell(0, 3)->coefficient(0) - expected) < 1e-12);
    }

    void rectangularNeighborhoodUsesTheColumnCount() {
        SelfOrganizedMap map(2, 3, 1, 1, 1., 10., .5);
        for (int row = 0; row < map.getN(); ++row)
            for (int column = 0; column < map.getM(); ++column)
                map.editCell(row, column)->setCoefficient(0, 2.);
        map.editCell(0, 2)->setCoefficient(0, 0.);
        SomTrainingSample sample(1);
        sample.setCoefficient(0, 0.);
        QList<SomTrainingSample> samples{sample};
        map.learn(samples);
        QVERIFY(map.cell(0, 1)->coefficient(0) < 2.);
        QCOMPARE(map.cell(1, 0)->coefficient(0), 2.);
    }

    void oneTrainingStepMovesOnlyTheWinnerAndUpdatesItsAnomaly() {
        SelfOrganizedMap map(1, 2, 1, 1, 0., 1., .5);
        SomTrainingSample sample(1);
        sample.setCoefficient(0, 1.);
        sample.setAnomaly(100.);
        QList<SomTrainingSample> samples{sample};
        auto *winner = map.editCell(0, 0);
        auto *other = map.editCell(0, 1);
        winner->setCoefficient(0, 0.);
        other->setCoefficient(0, 3.);
        map.learn(samples);
        QCOMPARE(winner->coefficient(0), .5);
        QCOMPARE(winner->getAnomaly(), 50.);
        QCOMPARE(other->coefficient(0), 3.);
        QCOMPARE(other->getAnomaly(), 0.);
    }

    void gaussianWeightDependsOnGridDistanceAndNotOnFeatureDistance() {
        SelfOrganizedMap map(1, 3, 1, 1, 2., 2., .5);
        SomTrainingSample sample(1);
        sample.setCoefficient(0, 0.);
        sample.setAnomaly(40.);
        QList<SomTrainingSample> samples{sample};
        map.editCell(0, 0)->setCoefficient(0, 0.);
        auto *other = map.editCell(0, 1);
        other->setCoefficient(0, 2.);
        auto *farther = map.editCell(0, 2);
        farther->setCoefficient(0, 2.);
        map.learn(samples);
        // An absolute tolerance of 1e-12 allows for libm rounding.
        QVERIFY(std::abs(other->coefficient(0) - (2. - std::exp(-.25))) < 1e-12);
        QVERIFY(std::abs(other->getAnomaly() - 20. * std::exp(-.25)) < 1e-12);
        QVERIFY(std::abs(farther->coefficient(0) - (2. - std::exp(-1.))) < 1e-12);
    }

    void permutingTrainingRowsKeepsTheHeldOutPrediction() {
        SelfOrganizedMap first(2, 3, 1, 5), second(2, 3, 1, 5);
        SomTrainingSample normal(1), anomalous(1), other(1), heldOut(1);
        normal.setCoefficient(0, .1);
        anomalous.setCoefficient(0, .8);
        anomalous.setAnomaly(100.);
        other.setCoefficient(0, .9);
        other.setAnomaly(60.);
        heldOut.setCoefficient(0, .63);
        QList<SomTrainingSample> ordered{normal, anomalous, other};
        QList<SomTrainingSample> reversed{other, anomalous, normal};
        first.learn(ordered);
        second.learn(reversed);
        const auto firstScore = first.score(heldOut);
        const auto secondScore = second.score(heldOut);
        QVERIFY(firstScore && secondScore);
        QCOMPARE(firstScore->anomaly, secondScore->anomaly);
        QCOMPARE(firstScore->match.index, secondScore->match.index);
        QCOMPARE(firstScore->match.distance, secondScore->match.distance);
    }
};

QTEST_MAIN(SomTest)
#include "test_som.moc"
