#include "PST/pst_predictor.h"
#include "temporary_files.h"

#include <QtTest>

namespace {
thread_local bool countSampleScans = false;
thread_local size_t scannedBytes = 0;
}

extern "C" size_t __real_strlen(const char *);
extern "C" size_t __wrap_strlen(const char *text) {
    const auto length = __real_strlen(text);
    if (countSampleScans && length >= 20000)
        scannedBytes += length;
    return length;
}
#include <array>
#include <cmath>

class PstTest : public QObject {
    Q_OBJECT

private slots:
    void contextIteratesMostRecentSymbolsAndWraps() {
        Context context(2);
        QVERIFY(!context.getIterator()->hasNext());
        context.add('1');
        context.add('2');
        context.add('3');
        QCOMPARE(context.getIterator(), &context);
        QCOMPARE(context.nextSymbol(), int('3'));
        QCOMPARE(context.nextSymbol(), int('2'));
        QVERIFY(!context.hasNext());
        QCOMPARE(context.getIterator()->nextSymbol(), int('3'));
    }

    void samplesReadWhitespaceSeparatedTokensAndAppend() {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        auto path = directory.filePath("tcp.samples");
        QVERIFY(writeFile(path, "12  345\n\t6\n"));
        Samples samples;
        QCOMPARE(samples.loadFromFile(directory.filePath("missing").toLocal8Bit()), -1);
        QCOMPARE(samples.numOfSamples(), 0);
        char initial[] = "77";
        samples.add(initial);
        QCOMPARE(samples.loadFromFile(path.toLocal8Bit()), 3);
        QCOMPARE(samples.numOfSamples(), 4);
        QCOMPARE(samples.sizeAll(), 8);
        QCOMPARE(samples.sizeSample(2), 3);
        QCOMPARE(QByteArray(samples.getSample(1)), QByteArray("12"));
        QCOMPARE(samples.getElem(2, 1), '4');
        QCOMPARE(static_cast<unsigned char>(samples.getElem(2, 3)), 255);
        QCOMPARE(samples.sizeSample(4), -1);
    }

    void accessingEverySymbolOfALongRecordingDoesNotRescanTheRecording() {
        QByteArray recording(80000, '1');
        recording[recording.size() - 1] = '2';
        Samples samples;
        samples.add(recording.data());
        int ones = 0;
        scannedBytes = 0;
        countSampleScans = true;
        for (int i = 0; i < samples.sizeSample(0); ++i)
            ones += samples.getElem(0, i) == '1';
        countSampleScans = false;
        QCOMPARE(ones, recording.size() - 1);
        QCOMPARE(samples.getElem(0, recording.size() - 1), BYTE('2'));
        QVERIFY2(scannedBytes <= size_t(recording.size()), "Access to individual symbols rescanned the entire recording");
    }

    void nodesFallBackToTheLongestAvailableContext() {
        std::array<double, 4> rootProb{.1, .3, .4, .2};
        std::array<double, 4> childProb{.1, .2, .6, .1};
        std::array<double, 4> grandchildProb{.1, .7, .1, .1};
        PstNode root("", rootProb.data(), rootProb.size());
        QCOMPARE(root.subTreeHeight(), 0);
        root.insert(2, childProb.data());
        auto *child = root.get(char(2));
        QVERIFY(child);
        child->insert(1, grandchildProb.data());
        auto *grandchild = child->get(char(1));
        QVERIFY(grandchild);
        QCOMPARE(root.getAlphabetSize(), 4);
        QCOMPARE(root.subTreeHeight(), 2);
        QCOMPARE(root.get(std::string(1, 2)), child);
        QCOMPARE(root.get(std::string(1, 3)), &root);

        QCOMPARE(root.get(std::string({1, 2})), grandchild);
        QCOMPARE(root.get(std::string({3, 1, 2})), grandchild);

        PstArithPredictor predictor(&root);
        std::array<double, 4> probabilities{};
        QCOMPARE(predictor.alphabetSize(), 4);
        QCOMPARE(predictor.predict(probabilities.data()), &root);
        QCOMPARE(probabilities[2], .4);
        predictor.increment(1);
        predictor.increment(2);
        QCOMPARE(predictor.predict(probabilities.data()), grandchild);
        QCOMPARE(probabilities[1], .7);
        predictor.increment(3);
        QCOMPARE(predictor.predict(probabilities.data()), &root);
    }

    void alternatingSampleHasConditionalProbabilitiesAndNaturalLogScore() {
        char training[] = "12121212";
        char empty[] = "";
        char afterOne[] = "1";
        char sequence[] = "1212";
        PstPredictor predictor;
        predictor.init(64, .01, 0, 0, 1.05, 1, .2);
        predictor.learn(training);
        QVERIFY(predictor.root);
        QCOMPARE(predictor.root->subTreeHeight(), 1);
        QCOMPARE(predictor.predict('1', empty), .5);
        QCOMPARE(predictor.predict('2', afterOne), 1.);
        QCOMPARE(predictor.logEval(empty), 0.);
        QVERIFY(std::abs(predictor.logEval(sequence) - std::log(2.)) < 1e-12);
        char unseen[] = "3";
        QCOMPARE(predictor.logEval(unseen), 100.);

        predictor.retrainForSeq(afterOne);
        QVERIFY(std::abs(predictor.predict('1', empty) - 7. / 12.) < 1e-12);
        QVERIFY(std::abs(predictor.predict('2', empty) - 5. / 12.) < 1e-12);
        QVERIFY(predictor.logEval(sequence) < std::log(2.));
    }

    void retrainingPreservesNormalizedProbabilities() {
        char training[] = "12121212";
        char sequence[] = "121212";
        char empty[] = "";
        PstPredictor predictor;
        predictor.init(64, .01, 0, .0001, 1.05, 1, 2.);
        predictor.learn(training);
        QCOMPARE(predictor.predict('3', empty), .0001);
        double initialSum = 0.;
        for (int symbol = 0; symbol < 64; ++symbol)
            initialSum += predictor.predict(char(symbol), empty);
        QVERIFY(std::abs(initialSum - 1.) < 1e-12);
        for (int i = 0; i < 8; ++i)
            predictor.retrainForSeq(sequence);
        double sum = 0.;
        for (int symbol = 0; symbol < 64; ++symbol) {
            const double p = predictor.predict(char(symbol), empty);
            QVERIFY(p >= 0. && p <= 1.);
            sum += p;
        }
        QVERIFY(std::abs(sum - 1.) < 1e-12);
        QVERIFY(std::isfinite(predictor.logEval(sequence)));
        QVERIFY(predictor.logEval(sequence) >= 0.);
    }

    void contextsWithAnUninformativeSuffixKeepTheirOwnDistribution() {
        // Each single bit has balanced successors. The pair determines the next bit.
        char a[] = "001", b[] = "011", c[] = "110", d[] = "100";
        Samples samples;
        for (auto *word : {a, b, c, d}) samples.add(word);
        PstBuilder builder(64);
        std::unique_ptr<PstNode> root(builder.build(&samples, .01, 0., .0001, 1.05, 2));
        QVERIFY(root);
        for (auto *word : {a, b, c, d}) {
            const std::string context(word, 2);
            auto *node = root->get(context);
            QCOMPARE(node->getString(), context);
            std::array<double, 64> probabilities{};
            node->predict(probabilities.data());
            QVERIFY(probabilities[static_cast<unsigned char>(word[2])] > .99);
        }
    }

    void alternatingFeedbackKeepsBothObservedOutcomesLearnable() {
        char training[] = "12", first[] = "1", second[] = "2", empty[] = "";
        PstPredictor predictor;
        predictor.init(64, .01, 0., .0001, 1.05, 2, 2.);
        predictor.learn(training);
        predictor.retrainForSeq(first);
        const double remaining = predictor.predict('2', empty);
        QVERIFY(remaining >= .0001);
        predictor.retrainForSeq(second);
        QVERIFY(predictor.predict('2', empty) > remaining);
    }

    void emptySamplesDoNotProduceAModel() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        Samples samples;
        PstPredictor predictor;
        predictor.init(64, .01, 0, .0001, 1.05, 1, .2);
        predictor.setName("empty");
        predictor.learn(&samples);
        QVERIFY(!predictor.root);
        QVERIFY(!QFile::exists("empty.dot"));
    }

    void rootOnlyModelScoresNonEmptySequence() {
        char training[] = "1";
        char sequence[] = "11";
        PstPredictor predictor;
        predictor.init(64, .01, 0, .0001, 1.05, 1, .2);
        predictor.learn(training);
        QVERIFY(predictor.root);
        QCOMPARE(predictor.root->subTreeHeight(), 0);
        const double expected = -2. * std::log(1. - 63. * .0001);
        QVERIFY(std::abs(predictor.logEval(sequence) - expected) < 1e-12);
    }

    void samplesOverloadExportsGraphWithTcpFlags() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        char training[] = "12121212";
        Samples samples;
        samples.add(training);
        PstPredictor predictor;
        predictor.init(64, .01, 0, 0, 1.05, 1, .2);
        predictor.setName("fixture");
        predictor.learn(&samples);
        QCOMPARE(readFile("fixture.dot"), QByteArray(
            "digraph g {\n"
            "node1[label =\"[-]\"];\n"
            "node2[label =\"[1]\nack:0 syn:1 fin:0 psh:0 urg:0 rst:0\\n\"];\n"
            "node1->node2 [label = \"0.5\"];\n"
            "node3[label =\"[2]\nack:1 syn:0 fin:0 psh:0 urg:0 rst:0\\n\"];\n"
            "node1->node3 [label = \"0.5\"];\n"
            "}"));
    }

    void invalidSmoothingReturnsNoModel() {
        char training[] = "1212";
        Samples samples;
        samples.add(training);
        PstBuilder builder(64);
        QVERIFY(builder.build(&samples, .01, 0, .02, 1.05, 1) == nullptr);
    }
};

QTEST_GUILESS_MAIN(PstTest)
#include "test_pst.moc"
