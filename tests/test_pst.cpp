#include "PST/pst_dot.h"
#include "PST/pst_predictor.h"
#include "temporary_files.h"

#include <QtTest>
static_assert(!std::is_copy_constructible_v<PstArithPredictor>);
static_assert(!std::is_copy_assignable_v<PstArithPredictor>);

namespace {
thread_local bool countSampleScans = false;
thread_local size_t scannedBytes = 0;
thread_local bool measureScoreWork = false;
thread_local int treeWalks = 0;
thread_local int copiedDistributions = 0;
}

extern "C" size_t __real_strlen(const char *);
extern "C" size_t __wrap_strlen(const char *text) {
    const auto length = __real_strlen(text);
    if (countSampleScans && length >= 20000)
        scannedBytes += length;
    return length;
}

extern "C" int __real__ZN7PstNode13subTreeHeightEv(PstNode *);
extern "C" int __wrap__ZN7PstNode13subTreeHeightEv(PstNode *node) {
    treeWalks += measureScoreWork;
    return __real__ZN7PstNode13subTreeHeightEv(node);
}

extern "C" bool __real__ZN7PstNode7predictESt4spanIdLm18446744073709551615EE(PstNode *, std::span<double>);
extern "C" bool
__wrap__ZN7PstNode7predictESt4spanIdLm18446744073709551615EE(PstNode *node, std::span<double> probabilities) {
    copiedDistributions += measureScoreWork;
    return __real__ZN7PstNode7predictESt4spanIdLm18446744073709551615EE(node, probabilities);
}
#include <array>
#include <cmath>
#include <limits>

class PstTest : public QObject {
    Q_OBJECT

private slots:
    void contextIteratesMostRecentSymbolsAndWraps() {
        Context context(2);
        QVERIFY(!context.getIterator().hasNext());
        context.add('1');
        context.add('2');
        context.add('3');
        QCOMPARE(&context.getIterator(), &context);
        QCOMPARE(context.nextSymbol(), int('3'));
        QCOMPARE(context.nextSymbol(), int('2'));
        QVERIFY(!context.hasNext());
        QCOMPARE(context.getIterator().nextSymbol(), int('3'));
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
        QCOMPARE(samples.getSample(2)->size(), 3u);
        QVERIFY(samples.getSample(1) == "12");
        QVERIFY(samples.getElem(2, 1) == '4');
        QVERIFY(!samples.getElem(2, 3));
        QVERIFY(!samples.getSample(4));
        QVERIFY(!samples.getElem(4, 0));
    }

    void highByteIsDistinctFromMissingSymbol() {
        Samples samples;
        const char record[]{'1', static_cast<char>(255), '\0'};
        samples.add(record);
        QVERIFY(samples.getElem(0, 0) == '1');
        QVERIFY(samples.getElem(0, 1) == 255);
        QVERIFY(!samples.getElem(0, 2));
    }

    void samplesCopyTheEntireBinaryRecord() {
        std::string record{'0', '\0', '2'};
        Samples samples;
        samples.add(record);
        record[2] = '3';
        QCOMPARE(samples.getSample(0)->size(), 3u);
        QVERIFY(samples.getElem(0, 1) == 0);
        QVERIFY(samples.getElem(0, 2) == '2');
    }

    void accessingEverySymbolOfALongRecordingDoesNotRescanTheRecording() {
        QByteArray recording(80000, '1');
        recording[recording.size() - 1] = '2';
        Samples samples;
        samples.add({recording.constData(), static_cast<std::size_t>(recording.size())});
        int ones = 0;
        scannedBytes = 0;
        countSampleScans = true;
        const auto length = samples.getSample(0)->size();
        for (std::size_t i = 0; i < length; ++i)
            ones += samples.getElem(0, i) == '1';
        countSampleScans = false;
        QCOMPARE(ones, recording.size() - 1);
        QVERIFY(samples.getElem(0, length - 1) == '2');
        QVERIFY2(scannedBytes <= size_t(recording.size()), "Access to individual symbols rescanned the entire recording");
    }

    void nodesFallBackToTheLongestAvailableContext() {
        std::array<double, 4> rootProb{.1, .3, .4, .2};
        std::array<double, 4> childProb{.1, .2, .6, .1};
        std::array<double, 4> grandchildProb{.1, .7, .1, .1};
        PstNode root("", rootProb);
        QCOMPARE(root.subTreeHeight(), 0);
        root.insert(2, childProb);
        auto *child = root.get(char(2));
        QVERIFY(child);
        child->insert(1, grandchildProb);
        auto *grandchild = child->get(char(1));
        QVERIFY(grandchild);
        QCOMPARE(root.getAlphabetSize(), 4);
        QCOMPARE(root.subTreeHeight(), 2);
        QCOMPARE(root.get(std::string(1, 2)), child);
        QCOMPARE(root.get(std::string(1, 3)), &root);

        QCOMPARE(root.get(std::string({1, 2})), grandchild);
        QCOMPARE(root.get(std::string({3, 1, 2})), grandchild);

        PstArithPredictor predictor(root);
        std::array<double, 4> probabilities{};
        QCOMPARE(predictor.alphabetSize(), 4);
        QVERIFY(!predictor.predict({}));
        QVERIFY(!predictor.predict(std::span(probabilities).first(3)));
        QCOMPARE(predictor.predict(probabilities), &root);
        QCOMPARE(probabilities[2], .4);
        predictor.increment(1);
        predictor.increment(2);
        QCOMPARE(predictor.predict(probabilities), grandchild);
        QCOMPARE(probabilities[1], .7);
        predictor.increment(3);
        QCOMPARE(predictor.predict(probabilities), &root);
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
        QVERIFY(std::isinf(predictor.logEval(unseen)));

        predictor.retrainForSeq(afterOne);
        QVERIFY(std::abs(predictor.predict('1', empty) - 7. / 12.) < 1e-12);
        QVERIFY(std::abs(predictor.predict('2', empty) - 5. / 12.) < 1e-12);
        QVERIFY(predictor.logEval(sequence) < std::log(2.));
    }

    void scoringUsesContextWithoutWalkingTheTreeOrCopyingDistributions() {
        char training[] = "12121212";
        PstPredictor predictor;
        predictor.init(64, .01, 0., 0., 1.05, 2, .2);
        predictor.learn(training);
        QVERIFY(predictor.root);
        QVERIFY(predictor.root->subTreeHeight() >= 1);
        treeWalks = copiedDistributions = 0;
        measureScoreWork = true;
        constexpr int evaluations = 64;
        double total = 0.;
        for (int i = 0; i < evaluations; ++i)
            total += predictor.logEval("1212");
        measureScoreWork = false;
        QVERIFY(std::abs(total - evaluations * std::log(2.)) < 1e-10);
        QCOMPARE(treeWalks, 0);
        QCOMPARE(copiedDistributions, 0);
    }

    void longSequencesRetainTheirRelativeLogProbabilities() {
        PstPredictor predictor;
        predictor.init(64, .01, 0., .0001, 1.05, 0, .2);
        char training[] = "1122";
        predictor.learn(training);
        const double loss = -std::log(predictor.predict('1', {}));
        QVERIFY(std::abs(predictor.logEval(std::string(200, '1')) - 200. * loss) < 1e-9);
        QVERIFY(predictor.logEval(std::string(201, '1')) > predictor.logEval(std::string(200, '1')));
    }

    void reinitializingTheAlphabetInvalidatesThePreviousModel() {
        PstPredictor predictor;
        predictor.init(64, .01, 0., .0001, 1.05, 0, .2);
        char training[] = "12";
        predictor.learn(training);
        QVERIFY(predictor.predict('1', {}) > 0.);
        predictor.init(128, .01, 0., .0001, 1.05, 0, .2);
        QVERIFY(std::isnan(predictor.logEval("1")));
        QCOMPARE(predictor.predict('1', {}), 0.);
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
        auto root = builder.build(samples, .01, 0., .0001, 1.05, 2);
        QVERIFY(root);
        for (auto *word : {a, b, c, d}) {
            const std::string context(word, 2);
            auto *node = root->get(context);
            QCOMPARE(node->getString(), context);
            std::array<double, 64> probabilities{};
            node->predict(probabilities);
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

    void fittingSeveralObservationsAtOneNodeDoesNotWorsenTheirSequence() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        Samples samples;
        samples.add("1");
        samples.add("2");
        PstPredictor predictor;
        predictor.init(64, .001, 0., .0001, 1.05, 0, 2.);
        predictor.learn(samples);
        char sequence[] = "12";
        const double before = predictor.logEval(sequence);
        predictor.retrainForSeq(sequence);
        QVERIFY(predictor.logEval(sequence) <= before + 1e-12);
    }

    void depthZeroUsesOnlyTheUnconditionalDistribution() {
        Samples samples;
        samples.add("121212");
        PstBuilder builder(64);
        auto root = builder.build(samples, .001, 0., .0001, 1.05, 0);
        QVERIFY(root);
        QCOMPARE(root->subTreeHeight(), 0);
    }

    void contextSupportCountsPositionsWithARecordedSuccessor() {
        Samples samples;
        for (const char *record : {"121", "112", "112", "2221"})
            samples.add(record);
        PstBuilder builder(64);
        auto root = builder.build(samples, .18, 0., .0001, 1.5, 2);
        QVERIFY(root);
        // One of the five length-two positions with a successor is "12".
        const std::string context = "12";
        QCOMPARE(root->get(context)->getString(), context);
    }

    void aFailedSampleLoadLeavesThePreviousCollectionIntact() {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto path = directory.filePath("samples");
        Samples samples;
        samples.add("12");
        QVERIFY(writeFile(path, QByteArray("22\n1\0" "2\n", 7)));
        QCOMPARE(samples.loadFromFile(path.toLocal8Bit()), -1);
        QCOMPARE(samples.numOfSamples(), 1);
        QVERIFY(samples.getSample(0) == "12");
    }

    void sampleRecordsAtTheLimitLoadAndLongerRecordsPreserveTheCollection() {
        QTemporaryDir directory;
        const auto path = directory.filePath("http.samples");
        const QByteArray record(65536, '1');
        QVERIFY(writeFile(path, record + '\n'));
        Samples samples;
        QCOMPARE(samples.loadFromFile(QFile::encodeName(path)), 1);
        QCOMPARE(samples.getSample(0)->size(), static_cast<std::size_t>(record.size()));
        QVERIFY(writeFile(path, record + "1\n"));
        QCOMPARE(samples.loadFromFile(QFile::encodeName(path)), -1);
        QCOMPARE(samples.numOfSamples(), 1);
    }

    void sampleEpochIsOnlyUpdatedByACompleteValidFile() {
        QTemporaryDir directory;
        const auto path = directory.filePath("http.samples");
        const QString epoch = "6a0a9ce2-7ccc-48fe-b257-89086489a7cb";
        QString error, loadedEpoch;
        QVERIFY(Samples::save(path, {"12"}, false, error, epoch));
        Samples samples;
        QCOMPARE(samples.loadFromFile(QFile::encodeName(path), &loadedEpoch), 1);
        QCOMPARE(loadedEpoch, epoch);
        for (const auto &invalid : {QByteArray("#feedback-epoch"), QByteArray("#feedback-epoch x\n13\n")}) {
            QVERIFY(writeFile(path, invalid));
            QCOMPARE(samples.loadFromFile(QFile::encodeName(path), &loadedEpoch), -1);
            QCOMPARE(loadedEpoch, epoch);
            QCOMPARE(samples.numOfSamples(), 1);
        }
    }

    void fileStateAndRecordLimitsProtectThePreviousSamples() {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto path = directory.filePath("bounded.samples");
        const QByteArray record(Samples::maximumRecordBytes, '1');
        const auto states = (record + '\n').repeated(16);
        const auto records = QByteArray("1\n").repeated(65536);
        QString error;
        Samples samples;
        samples.add("12");
        for (const auto &input : {records, states}) {
            QVERIFY(writeFile(path, input + "1\n"));
            QCOMPARE(samples.loadFromFile(QFile::encodeName(path), nullptr, '0', '3', &error), -1);
            QVERIFY(error.contains("budget"));
            QVERIFY(writeFile(path, input));
            QVERIFY(!Samples::save(path, {"1"}, true, error));
            QCOMPARE(readFile(path), input);
        }
        QVERIFY(!Samples::save(path, {record + '1'}, false, error));
        QVERIFY(error.contains("65536"));

        QFile oversized(path);
        QVERIFY(oversized.open(QIODevice::WriteOnly));
        QVERIFY(oversized.resize(8 * 1024 * 1024 + 1));
        oversized.close();
        QCOMPARE(samples.loadFromFile(QFile::encodeName(path), nullptr, '0', '3', &error), -1);
        QVERIFY(error.contains("8 MiB"));
        QVERIFY(!Samples::save(path, {"1"}, true, error));
        QCOMPARE(QFileInfo(path).size(), qint64(8 * 1024 * 1024 + 1));

        QVERIFY(writeFile(path, "14\n"));
        QCOMPARE(samples.loadFromFile(QFile::encodeName(path), nullptr, '0', '3', &error), -1);
        QVERIFY(error.contains("invalid state"));
        QCOMPARE(samples.numOfSamples(), 1);
        QVERIFY(samples.getSample(0) == "12");
    }

    void emptySamplesDoNotProduceAModel() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        Samples samples;
        PstPredictor predictor;
        predictor.init(64, .01, 0, .0001, 1.05, 1, .2);
        predictor.learn(samples);
        QVERIFY(!writePstDot(predictor.root.get(), "empty.dot"));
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

    void heldOutStateSequencesKeepKnownAndUnseenTransitionsOnOppositeSidesOfTheThreshold() {
        PstPredictor predictor;
        predictor.init(64, .001, 0, .0001, 1.05, 2, .2);
        char training[] = "122222222222";
        predictor.learn(training);
        QVERIFY(predictor.root);
        const auto alert = [&predictor](std::string_view trace) {
            return predictor.logEval(trace) / (-std::log(.0001) * trace.size()) >= .40;
        };
        const std::string_view normal[]{"2222", "12222", "2222222"};
        const std::string_view unusual[]{"9902", "2:9", "00222"};
        const auto falseAlarms = std::count_if(std::begin(normal), std::end(normal), alert);
        const auto missed = std::count_if(std::begin(unusual), std::end(unusual),
                                          [&](auto trace) { return !alert(trace); });
        QCOMPARE(falseAlarms, 0);
        QCOMPARE(missed, 0);
    }

    void trainedTreeExportsGraphWithTcpFlags() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        char training[] = "12121212";
        Samples samples;
        samples.add(training);
        PstPredictor predictor;
        predictor.init(64, .01, 0, 0, 1.05, 1, .2);
        predictor.learn(samples);
        QVERIFY(writePstDot(predictor.root.get(), "fixture.dot"));
        QCOMPARE(readFile("fixture.dot"), QByteArray(
            "digraph g {\n"
            "node1[label =\"[-]\"];\n"
            "node2[label =\"[1]\\nack:0 syn:1 fin:0 psh:0 urg:0 rst:0\\n\"];\n"
            "node1->node2;\n"
            "node3[label =\"[2]\\nack:1 syn:0 fin:0 psh:0 urg:0 rst:0\\n\"];\n"
            "node1->node3;\n"
            "}"));
    }

    void graphEscapesContextTextAndEachExportStartsWithTheSameNodeIds() {
        std::vector<double> probabilities(256, 1. / 256.);
        PstNode root("-", probabilities);
        root.insert('"', probabilities);
        root.insert('\\', probabilities);
        const auto first = renderPstDot(root);
        QCOMPARE(first, renderPstDot(root));
        QVERIFY(first.contains("[\\\"-]"));
        QVERIFY(first.contains("[\\\\-]"));
    }

    void graphWriteFailureLeavesTheTrainedModelAvailable() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(QDir().mkdir("unwritable.dot"));
        Samples samples;
        samples.add("12121212");
        PstPredictor predictor;
        predictor.init(64, .01, 0, .0001, 1.05, 2, .2);
        predictor.learn(samples);
        QVERIFY(!writePstDot(predictor.root.get(), "unwritable.dot"));
        QVERIFY(std::isfinite(predictor.logEval("1212")));
        QVERIFY(QFileInfo("unwritable.dot").isDir());
    }

    void invalidPstParametersDoNotProduceAModel() {
        const double nan = std::numeric_limits<double>::quiet_NaN();
        Samples samples;
        samples.add("1212");
        PstBuilder builder(64);
        QVERIFY(!builder.build(Samples{}, .01, 0, .001, 1.05, 1));
        for (int alphabet : {0, 257}) {
            PstBuilder invalid(alphabet);
            QVERIFY(!invalid.build(samples, .01, 0, .001, 1.05, 1));
        }
        QVERIFY(!builder.build(samples, .01, 0, .001, 1.05, -1));
        for (double support : {-1., 1.01, nan})
            QVERIFY(!builder.build(samples, support, 0, .001, 1.05, 1));
        for (double alpha : {-.1, nan})
            QVERIFY(!builder.build(samples, .01, alpha, .001, 1.05, 1));
        for (double floor : {-.1, .02, nan})
            QVERIFY(!builder.build(samples, .01, 0, floor, 1.05, 1));
        for (double ratio : {.99, nan})
            QVERIFY(!builder.build(samples, .01, 0, .001, ratio, 1));
    }
};

QTEST_GUILESS_MAIN(PstTest)
#include "test_pst.moc"
