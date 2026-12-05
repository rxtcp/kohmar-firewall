#include "SOM/selforganizedmap.h"
#include "temporary_files.h"

#include <QtTest>
#include <QLockFile>
#include <QScopeGuard>
#include <climits>
#include <cmath>
#include <cstdlib>
#include <limits>

class SomTest : public QObject {
    Q_OBJECT

private slots:
    void preciseTrainingVectorsRetainIndependentLabels() {
        SelfOrganizedMap map(1, 2, 1);
        SampleSom normal(1), unusual(1);
        normal.setKoeff(0, 1.);
        unusual.setKoeff(0, 1.0000001);
        unusual.setAnomaly(85.);
        QList<SampleSom *> samples{&normal, &unusual};
        map.learn(&samples);
        QCOMPARE(map.score(&normal), 0.);
        QCOMPARE(map.score(&unusual), 85.);
    }
    void init() { std::srand(1729); }

    void protocolPercentageCanOutweighAModerateDifferenceInPacketLength() {
        SelfOrganizedMap map(1, 2, 2, 1, 1, 1, .1, {2000., 100.});
        const double sameSize[]{512., 0.};
        const double sameProtocol[]{912., 100.};
        QVERIFY(map.getNeuron(0, 0)->setKoeffs(sameSize, 2));
        QVERIFY(map.getNeuron(0, 1)->setKoeffs(sameProtocol, 2));
        SampleSom input(2);
        input.setKoeff(0, 512.);
        input.setKoeff(1, 100.);
        double distance = 0.;
        QCOMPARE(map.recognize(&input, &distance), 1);
        QVERIFY(std::abs(distance - .2) < 1e-12);
    }

    void neuronStartsWithSeededCoefficientsAndZeroAnomaly() {
        const double expected = double(std::rand()) / RAND_MAX;
        std::srand(1729);
        Neuron scalar(1);
        QCOMPARE(scalar.getDimension(), 1);
        QCOMPARE(scalar.getKoeff(0), expected);
        QCOMPARE(scalar.getAnomaly(), 0.);
        QCOMPARE(scalar.getKoeff(1), 0.);
        QVERIFY(!scalar.setKoeff(1, 3.));
        double values[] = {.2, .4};
        double scalarValue[]{.2};
        QVERIFY(scalar.setKoeffs(scalarValue));
        QVERIFY(!scalar.setKoeffs(values, 2));
        QCOMPARE(scalar.getKoeffs()[0], .2);
        QVERIFY(!scalar.setKoeff(-1, 0.));
        QCOMPARE(scalar.getKoeff(-1), 0.);
        scalar.setAnomaly(65.);
        QCOMPARE(scalar.getAnomaly(), 65.);

        Neuron vector(2);
        QVERIFY(vector.setKoeff(0, .8));
        QVERIFY(vector.setKoeffs(values));
        QCOMPARE(vector.getKoeff(0), .2);
        QCOMPARE(vector.getKoeff(1), .4);
    }

    void sampleReaderUsesRequestedFileAndPreservesOrder() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeFile("flow.samples", "1\n99 9\n"));
        QVERIFY(writeFile("different.samples", "2\n25 .1 .2\n80 .3 .4\n"));
        const auto samples = SampleSom::loadFromFile("different.samples");
        QCOMPARE(samples.size(), 2);
        QCOMPARE(samples.at(0)->getDimension(), 2);
        QCOMPARE(samples.at(0)->getAnomaly(), 25.);
        QCOMPARE(samples.at(0)->getKoeff(1), .2);
        QCOMPARE(samples.at(1)->getAnomaly(), 80.);
        QCOMPARE(samples.at(1)->getKoeff(0), .3);
        qDeleteAll(samples);
    }

    void missingFlowSamplesReportsTheFileAndReturnsAnEmptyList() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QString error;
        QVERIFY(SampleSom::loadFromFile("missing.samples", &error).isEmpty());
        QVERIFY(error.contains("missing.samples"));
    }

    void truncatedTrainingRecordRejectsTheFile() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeFile("flow.samples", "2\n25 1 2\n80 3\n"));
        auto samples = SampleSom::loadFromFile("flow.samples");
        const int count = samples.size();
        qDeleteAll(samples);
        QCOMPARE(count, 0);
    }

    void trafficTrainingFileRejectsImpossibleFeaturesAndCanRoundTripWindow250() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QString error;
        QVERIFY(writeFile("flow.samples", "8\n#window 20\n0 28 1 101 0 0 100 20 0\n"));
        QVERIFY(SampleSom::loadFromFile("flow.samples", &error).isEmpty());
        QVERIFY(!error.isEmpty());
        SampleSom value(8);
        value.setKoeff(0, 28);
        value.setKoeff(1, 1);
        value.setKoeff(5, 100);
        value.setKoeff(6, 250);
        QVERIFY(SampleSom::save("flow.samples", {&value}, 250, false, false, error));
        int window = 0;
        const auto loaded = SampleSom::loadFromFile("flow.samples", &error, &window);
        QCOMPARE(window, 250);
        QCOMPARE(loaded.size(), 1);
        QCOMPARE(loaded.first()->getKoeff(6), 250.);
        qDeleteAll(loaded);
        value.setKoeff(6, 251.);
        QVERIFY(!SampleSom::save("flow.samples", {&value}, 250, false, false, error));
    }

    void invalidTrainingMetadataAndFeaturesRejectTheWholeFile_data() {
        QTest::addColumn<QByteArray>("input");
        QTest::newRow("missing-dimension") << QByteArray();
        QTest::newRow("missing-reference-window") << QByteArray("9\n#window\n");
        QTest::newRow("missing-label") << QByteArray("1\nlabel\n");
        QTest::newRow("noninteger-dimension") << QByteArray("8x\n");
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
        const auto samples = SampleSom::loadFromFile(path, &error, &window);
        const auto count = samples.size();
        qDeleteAll(samples);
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
        const auto samples = SampleSom::loadFromFile(path, &error);
        QVERIFY(error.isEmpty());
        QCOMPARE(samples.size(), 2);
        QCOMPARE(samples.first()->getKoeff(8), 20000.);
        QCOMPARE(samples.last()->getKoeff(8), 80000.);
        qDeleteAll(samples);
    }

    void oversizedTrainingSetFailsAsAWhole() {
        QTemporaryDir directory;
        const auto path = directory.filePath("flow.samples");
        QVERIFY(writeFile(path, "1\n" + QByteArray("0 1\n").repeated(SampleSom::maximumTrainingRecords + 1)));
        QString error;
        const auto samples = SampleSom::loadFromFile(path, &error);
        const auto count = samples.size();
        qDeleteAll(samples);
        QCOMPARE(count, 0);
        QVERIFY(error.contains("limit"));
    }

    void legacyTrainingFileCanAcquireAReferenceWindowOnAppend() {
        QTemporaryDir directory;
        const auto path = directory.filePath("flow.samples");
        QVERIFY(writeFile(path, "8\n85 28 1 0 0 0 100 20 0\n"));
        SampleSom sample(8);
        const double values[]{40., 1., 0., 0., 0., 0., 20., 0.};
        QVERIFY(sample.setKoeffs(values, 8));
        QString error;
        QVERIFY(SampleSom::save(path, {&sample}, 20, true, false, error));
        int window = 0;
        const auto loaded = SampleSom::loadFromFile(path, &error, &window);
        QCOMPARE(window, 20);
        QCOMPARE(loaded.size(), 2);
        QCOMPARE(loaded.first()->getAnomaly(), 85.);
        QCOMPARE(loaded.first()->getKoeff(6), 20.);
        QCOMPARE(loaded.last()->getKoeff(0), 40.);
        qDeleteAll(loaded);
    }

    void rejectedTrainingSavesLeaveThePreviousFileReadable() {
        QTemporaryDir directory;
        const auto path = directory.filePath("flow.samples");
        SampleSom value(8), other(9), invalidLabel(8);
        invalidLabel.setAnomaly(101);
        QString error;
        QVERIFY(SampleSom::save(path, {&value}, 20, false, false, error));
        const auto original = readFile(path);
        QVERIFY(!SampleSom::save(path, {}, 20, false, false, error));
        QVERIFY(!SampleSom::save(path, {&value}, -1, false, false, error));
        QVERIFY(!SampleSom::save(path, {&value}, 301, false, false, error));
        QVERIFY(!SampleSom::save(path, {nullptr}, 20, false, false, error));
        QVERIFY(!SampleSom::save(path, {&value, nullptr}, 20, false, false, error));
        QVERIFY(!SampleSom::save(path, {&value, &other}, 20, false, false, error));
        QVERIFY(!SampleSom::save(path, {&invalidLabel}, 20, false, false, error));
        QVERIFY(!SampleSom::save(path, {&other}, 20, true, false, error));
        QVERIFY(!SampleSom::save(path, {&value}, 40, true, false, error));
        QLockFile concurrentWriter(path + ".lock");
        QVERIFY(concurrentWriter.tryLock(0));
        QVERIFY(!SampleSom::save(path, {&value}, 20, true, false, error));
        QVERIFY(!error.isEmpty());
        QCOMPARE(readFile(path), original);
    }

    void appendCreatesAHeaderAndPreservesCompatibleRecords() {
        QTemporaryDir directory;
        const auto path = directory.filePath("training.samples");
        SampleSom sample(1);
        sample.setAnomaly(85.);
        sample.setKoeff(0, 7.);
        QString error;
        QVERIFY(SampleSom::save(path, {&sample}, 0, true, false, error));
        QVERIFY(SampleSom::save(path, {&sample}, 0, true, true, error));
        auto loaded = SampleSom::loadFromFile(path, &error);
        const auto deleteSamples = qScopeGuard([&] { qDeleteAll(loaded); });
        QCOMPARE(loaded.size(), 2);
        QCOMPARE(loaded.first()->getAnomaly(), 85.);
        QCOMPARE(loaded.last()->getAnomaly(), 0.);
        QCOMPARE(loaded.last()->getKoeff(0), 7.);

        const auto empty = directory.filePath("empty.samples");
        QVERIFY(writeFile(empty, {}));
        QVERIFY(SampleSom::save(empty, {&sample}, 0, true, false, error));
        QCOMPARE(readFile(empty), QByteArray("1\n\n85\n7\n\n"));
        QVERIFY(!SampleSom::save(directory.path(), {&sample}, 0, false, false, error));
        QVERIFY(!error.isEmpty());
    }

    void trainingFilePreservesFractionalFeaturesAcrossRestart() {
        QTemporaryDir directory;
        const auto path = directory.filePath("flow.samples");
        SampleSom value(9);
        value.setKoeff(0, 1000. / 3.);
        value.setKoeff(1, 2.);
        value.setKoeff(5, 100. / 3.);
        value.setKoeff(8, 24. / 7.);
        QString error;
        QVERIFY(SampleSom::save(path, {&value}, 20, false, false, error));
        int window = 0;
        const auto samples = SampleSom::loadFromFile(path, &error, &window);
        const auto count = samples.size();
        std::unique_ptr<SampleSom> read(count == 1 ? samples.first() : nullptr);
        if (!read)
            qDeleteAll(samples);
        QCOMPARE(count, 1);
        QCOMPARE(window, 20);
        QCOMPARE(read->getKoeff(0), value.getKoeff(0));
        QCOMPARE(read->getKoeff(5), value.getKoeff(5));
        QCOMPARE(read->getKoeff(8), value.getKoeff(8));
    }

    void dimensionAndTrainingParametersAreValidatedAtTheMapBoundary() {
        SelfOrganizedMap map(1, 2, 2);
        SampleSom missing(1), extra(3);
        QCOMPARE(map.recognize(&missing), -1);
        QCOMPARE(map.recognize(&extra), -1);
        QVERIFY(std::isnan(map.score(&missing)));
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
        QVERIFY(!map.getNeuron(0, 2));
        QVERIFY(!map.getNeuron(1, 0));
        QVERIFY(!map.getNeuron(-1, 0));
        QVERIFY(!map.getNeuron(0, -1));
    }

    void invalidTrainingVectorsLeaveTheMapUntouched() {
        SelfOrganizedMap map(1, 1, 2);
        const auto initial = map.getNeuron(0, 0)->getKoeff(0);
        SampleSom invalid(2), wrongDimension(1);
        invalid.setKoeff(0, std::numeric_limits<double>::quiet_NaN());
        QList<SampleSom *> samples{nullptr, &wrongDimension, &invalid};
        map.learn(nullptr);
        map.learn(&samples);
        QCOMPARE(map.getNeuron(0, 0)->getKoeff(0), initial);
        QCOMPARE(map.recognize(&invalid), -1);
        QCOMPARE(map.recognize(nullptr), -1);
    }

    void creatingAndRecognizingSamplesDoesNotChangeTheNextMap() {
        SampleSom training(2);
        training.setKoeff(0, .4);
        training.setKoeff(1, .6);
        QList<SampleSom *> samples{&training};
        SelfOrganizedMap first(2, 2, 2);
        first.learn(&samples);
        for (int i = 0; i < 13; ++i) {
            std::rand();
            SampleSom unrelated(2);
            first.recognize(&unrelated);
        }
        SelfOrganizedMap second(2, 2, 2);
        second.learn(&samples);
        for (int row = 0; row < 2; ++row)
            for (int column = 0; column < 2; ++column)
                for (int feature = 0; feature < 2; ++feature)
                    QCOMPARE(first.getNeuron(row, column)->getKoeff(feature),
                             second.getNeuron(row, column)->getKoeff(feature));
    }

    void winnerUsesFractionalDistances() {
        SelfOrganizedMap map(1, 3, 1);
        QCOMPARE(map.getN(), 1);
        QCOMPARE(map.getM(), 3);
        SampleSom sample(1);
        sample.setKoeff(0, 0.);
        map.getNeuron(0, 0)->setKoeff(0, .9);
        map.getNeuron(0, 1)->setKoeff(0, .4);
        map.getNeuron(0, 2)->setKoeff(0, .1);
        QCOMPARE(map.recognize(&sample), 2);

        map.getNeuron(0, 0)->setKoeff(0, .1);
        QCOMPARE(map.recognize(&sample), 0);
    }

    void trainingDecaysTheLearningRateAcrossIterations() {
        SelfOrganizedMap map(1, 1, 1, 3, 0., 1., .8);
        SampleSom sample(1);
        sample.setKoeff(0, 1.);
        map.getNeuron(0, 0)->setKoeff(0, 0.);
        QList<SampleSom *> samples{&sample};
        map.learn(&samples);
        const double expected = 1. - (1. - .8) * (1. - .4) * (1. - .2);
        QVERIFY(std::abs(map.getNeuron(0, 0)->getKoeff(0) - expected) < 1e-12);
    }

    void trainingShrinksTheNeighborhoodAcrossIterations() {
        SelfOrganizedMap map(1, 4, 1, 3, 3., 10., .5);
        SampleSom sample(1);
        sample.setKoeff(0, 0.);
        map.getNeuron(0, 0)->setKoeff(0, 0.);
        for (int column = 1; column < 4; ++column)
            map.getNeuron(0, column)->setKoeff(0, 2.);
        QList<SampleSom *> samples{&sample};
        map.learn(&samples);
        // The last neuron is inside the radius only during the first pass.
        const double expected = 2. * (1. - .5 * std::exp(-9. / 100.));
        QVERIFY(std::abs(map.getNeuron(0, 3)->getKoeff(0) - expected) < 1e-12);
    }

    void rectangularNeighborhoodUsesTheColumnCount() {
        SelfOrganizedMap map(2, 3, 1, 1, 1., 10., .5);
        for (int row = 0; row < map.getN(); ++row)
            for (int column = 0; column < map.getM(); ++column)
                map.getNeuron(row, column)->setKoeff(0, 2.);
        map.getNeuron(0, 2)->setKoeff(0, 0.);
        SampleSom sample(1);
        sample.setKoeff(0, 0.);
        QList<SampleSom *> samples{&sample};
        map.learn(&samples);
        QVERIFY(map.getNeuron(0, 1)->getKoeff(0) < 2.);
        QCOMPARE(map.getNeuron(1, 0)->getKoeff(0), 2.);
    }

    void oneTrainingStepMovesOnlyTheWinnerAndUpdatesItsAnomaly() {
        SelfOrganizedMap map(1, 2, 1, 1, 0., 1., .5);
        SampleSom sample(1);
        sample.setKoeff(0, 1.);
        sample.setAnomaly(100.);
        QList<SampleSom *> samples{&sample};
        auto *winner = map.getNeuron(0, 0);
        auto *other = map.getNeuron(0, 1);
        winner->setKoeff(0, 0.);
        other->setKoeff(0, 3.);
        map.learn(&samples);
        QCOMPARE(winner->getKoeff(0), .5);
        QCOMPARE(winner->getAnomaly(), 50.);
        QCOMPARE(other->getKoeff(0), 3.);
        QCOMPARE(other->getAnomaly(), 0.);
    }

    void gaussianWeightDependsOnGridDistanceAndNotOnFeatureDistance() {
        SelfOrganizedMap map(1, 3, 1, 1, 2., 2., .5);
        SampleSom sample(1);
        sample.setKoeff(0, 0.);
        sample.setAnomaly(40.);
        QList<SampleSom *> samples{&sample};
        map.getNeuron(0, 0)->setKoeff(0, 0.);
        auto *other = map.getNeuron(0, 1);
        other->setKoeff(0, 2.);
        auto *farther = map.getNeuron(0, 2);
        farther->setKoeff(0, 2.);
        map.learn(&samples);
        // An absolute tolerance of 1e-12 allows for libm rounding.
        QVERIFY(std::abs(other->getKoeff(0) - (2. - std::exp(-.25))) < 1e-12);
        QVERIFY(std::abs(other->getAnomaly() - 20. * std::exp(-.25)) < 1e-12);
        QVERIFY(std::abs(farther->getKoeff(0) - (2. - std::exp(-1.))) < 1e-12);
    }

    void permutingTrainingRowsKeepsTheHeldOutPrediction() {
        SelfOrganizedMap first(2, 3, 1, 5), second(2, 3, 1, 5);
        SampleSom normal(1), anomalous(1), other(1), heldOut(1);
        normal.setKoeff(0, .1);
        anomalous.setKoeff(0, .8);
        anomalous.setAnomaly(100.);
        other.setKoeff(0, .9);
        other.setAnomaly(60.);
        heldOut.setKoeff(0, .63);
        QList<SampleSom *> ordered{&normal, &anomalous, &other};
        QList<SampleSom *> reversed{&other, &anomalous, &normal};
        first.learn(&ordered);
        second.learn(&reversed);
        int firstWinner = -1, secondWinner = -1;
        const auto score = first.score(&heldOut, &firstWinner);
        QCOMPARE(second.score(&heldOut, &secondWinner), score);
        QCOMPARE(firstWinner, secondWinner);
    }
};

QTEST_MAIN(SomTest)
#include "test_som.moc"
