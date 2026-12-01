#include "SOM/selforganizedmap.h"
#include "temporary_files.h"

#include <QtTest>
#include <cmath>
#include <cstdlib>

class SomTest : public QObject {
    Q_OBJECT

private slots:
    void init() { std::srand(1729); }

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
        QVERIFY(scalar.setKoeffs(values));
        QCOMPARE(scalar.getKoeffs()[0], .2);
        scalar.setAnomaly(65.);
        QCOMPARE(scalar.getAnomaly(), 65.);

        Neuron vector(2);
        QVERIFY(vector.setKoeff(0, .8));
        QVERIFY(!vector.setKoeffs(values));
        QCOMPARE(vector.getKoeff(0), .8);
    }

    void sampleReaderUsesCurrentDirectoryFlowSamplesAndPreservesOrder() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeFile("different.samples", "1\n99 9\n"));
        QVERIFY(writeFile("flow.samples", "2\n25 .1 .2\n80 .3 .4\n"));
        const auto samples = SampleSom::loadFromFile("different.samples");
        QCOMPARE(samples.size(), 2);
        QCOMPARE(samples.at(0)->getDimension(), 2);
        QCOMPARE(samples.at(0)->getAnomaly(), 25.);
        QCOMPARE(samples.at(0)->getKoeff(1), .2);
        QCOMPARE(samples.at(1)->getAnomaly(), 80.);
        QCOMPARE(samples.at(1)->getKoeff(0), .3);
        qDeleteAll(samples);
    }

    void missingFlowSamplesShowsAnErrorAndReturnsAnEmptyList() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QString error;
        QTimer::singleShot(0, [&] {
            if (auto *box = qobject_cast<QMessageBox *>(QApplication::activeModalWidget())) {
                error = box->text();
                box->accept();
            }
        });
        QVERIFY(SampleSom::loadFromFile("unused").isEmpty());
        QVERIFY(error.contains("training sample"));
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
        SelfOrganizedMap map(1, 1, 1, 3, 0., 1., 1., .5);
        SampleSom sample(1);
        sample.setKoeff(0, 1.);
        map.getNeuron(0, 0)->setKoeff(0, 0.);
        QList<SampleSom *> samples{&sample};
        map.learn(&samples);
        const double thirdRate = .9 * std::pow(.2 / .9, 1. / 3.);
        const double expected = 1. - (1. - .5) * (1. - .9) * (1. - thirdRate);
        QVERIFY(std::abs(map.getNeuron(0, 0)->getKoeff(0) - expected) < 1e-12);
    }

    void trainingShrinksTheNeighborhoodAcrossIterations() {
        SelfOrganizedMap map(1, 4, 1, 3, 0., 1., 10., .5);
        SampleSom sample(1);
        sample.setKoeff(0, 0.);
        map.getNeuron(0, 0)->setKoeff(0, 0.);
        for (int column = 1; column < 4; ++column)
            map.getNeuron(0, column)->setKoeff(0, 2.);
        QList<SampleSom *> samples{&sample};
        map.learn(&samples);
        // The last neuron is inside the radius only during the second pass.
        const double expected = 2. * (1. - .9 * std::exp(-4. / 100.));
        QVERIFY(std::abs(map.getNeuron(0, 3)->getKoeff(0) - expected) < 1e-12);
    }

    void rectangularNeighborhoodUsesTheColumnCount() {
        SelfOrganizedMap map(2, 3, 1, 1, 1., 1., 10., .5);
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

    void oneTrainingStepMovesOnlyTheWinnerAndCapsItsAnomaly() {
        SelfOrganizedMap map(1, 2, 1, 1, 0., 99., 1., .5);
        SampleSom sample(1);
        sample.setKoeff(0, 1.);
        sample.setAnomaly(250.);
        QList<SampleSom *> samples{&sample};
        auto *winner = map.getNeuron(0, 0);
        auto *other = map.getNeuron(0, 1);
        winner->setKoeff(0, 0.);
        other->setKoeff(0, 3.);
        map.learn(&samples);
        QCOMPARE(winner->getKoeff(0), .5);
        QCOMPARE(winner->getAnomaly(), 100.);
        QCOMPARE(other->getKoeff(0), 3.);
        QCOMPARE(other->getAnomaly(), 0.);
    }

    void neighbouringNeuronUsesGaussianWeight() {
        SelfOrganizedMap map(1, 2, 1, 1, 1., 2., 2., .5);
        SampleSom sample(1);
        sample.setKoeff(0, 0.);
        sample.setAnomaly(40.);
        QList<SampleSom *> samples{&sample};
        map.getNeuron(0, 0)->setKoeff(0, 0.);
        auto *other = map.getNeuron(0, 1);
        other->setKoeff(0, 2.);
        map.learn(&samples);
        // An absolute tolerance of 1e-12 allows for libm rounding of exp(-1).
        QVERIFY(std::abs(other->getKoeff(0) - (2. - std::exp(-1.))) < 1e-12);
        QVERIFY(std::abs(other->getAnomaly() - 20. * std::exp(-1.)) < 1e-12);
    }
};

QTEST_MAIN(SomTest)
#include "test_som.moc"
