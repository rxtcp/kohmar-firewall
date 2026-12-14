#include "ADS/widgets/experiments/experiments_window.h"
#include "ADS/widgets/experiments/dataset_view.h"
#include "ADS/widgets/experiments/quality_view.h"
#include "ADS/widgets/experiments/performance_view.h"
#include "ADS/widgets/experiments/score_view.h"
#include "ADS/widgets/experiments/report_io.h"

#include <QComboBox>
#include <QChildEvent>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QHash>
#include <QJsonObject>
#include <QJsonDocument>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSpinBox>
#include <QTableView>
#include <QTableWidget>
#include <QTabWidget>
#include <QTemporaryDir>
#include <QTimer>
#include <QtTest>

namespace {
using experiments::ExperimentsWindow;

QString fixture(const QString &filename) {
    return QDir(qEnvironmentVariable("ADS_EXPERIMENT_FIXTURES")).absoluteFilePath(filename);
}

void configure(ExperimentsWindow &window, const QString &workspace) {
    window.findChild<QLineEdit *>("experimentEvaluator")
        ->setText(qEnvironmentVariable("ADS_EXPERIMENT_EVAL"));
    window.findChild<QLineEdit *>("experimentProfile")
        ->setText(QDir(QCoreApplication::applicationDirPath()).absoluteFilePath("../ads-data"));
    window.findChild<QLineEdit *>("experimentWorkspace")->setText(workspace);
    window.findChild<QLineEdit *>("experimentScripts")
        ->setText(QDir(QCoreApplication::applicationDirPath()).absoluteFilePath("../ads-tools"));
}

QString status(const ExperimentsWindow &window) {
    return window.findChild<QLabel *>("experimentStatus")->text();
}

void run(ExperimentsWindow &window, const QString &filename) {
    window.findChild<QLineEdit *>("experimentPcap")->setText(fixture(filename));
    auto *button = window.findChild<QPushButton *>("runPcap");
    button->setFocus();
    QTest::keyClick(button, Qt::Key_Space);
}

QString runPath(const ExperimentsWindow &window) {
    return window.findChild<QComboBox *>("runHistory")->currentData().toString();
}

void click(ExperimentsWindow &window, const char *name) { window.findChild<QPushButton *>(name)->click(); }

class DialogConstructionObserver final : public QObject {
  public:
    bool nativeDisabledWhenCreated(QObject *dialog) const { return observations.value(dialog); }

  protected:
    bool eventFilter(QObject *watched, QEvent *event) override {
        if (event->type() == QEvent::ChildAdded) {
            auto *child = static_cast<QChildEvent *>(event)->child();
            if (child->isWidgetType())
                observations.insert(child, QCoreApplication::testAttribute(Qt::AA_DontUseNativeDialogs));
        }
        return QObject::eventFilter(watched, event);
    }

  private:
    QHash<QObject *, bool> observations;
};
} // namespace

class ExperimentsTest final : public QObject {
    Q_OBJECT

  private slots:
    void browseUsesQtDialogAndSetsTheSelectedPath();
    void keyboardRunOpensIdenticalCliScoresAndSelectsTimelineObservation();
    void allRowsRemainReachableAndEmptyOrSkippedCapturesExplainCoverage();
    void denseTimelineRetainsRareAlertAndOldTableStaysAvailableDuringIndexing();
    void badInputsCanBeCorrectedAndMissingPacketExportAllowsInspection();
    void cancellingAndClosingStopsTheActiveProcess();
    void manifestRoundTripAndQualityDrillDown();
    void batchPausesAndPreservesCompletedRuns();
    void performanceRunsAndImportsReports();
    void benchmarkCancellationStopsChildBeforeNextRepeat();
    void cancellingBatchLeavesLaterCapturesUnstarted();
};

void ExperimentsTest::browseUsesQtDialogAndSetsTheSelectedPath() {
    ExperimentsWindow window;
    DialogConstructionObserver construction;
    window.installEventFilter(&construction);
    window.show();

    const auto choose = [&window, &construction](const QString &name, const QString &path) {
        const auto buttons = window.findChildren<QPushButton *>();
        const auto browse =
            std::find_if(buttons.cbegin(), buttons.cend(), [&name](const QPushButton *button) {
                return button->accessibleName() == "Browse for " + name;
            });
        QVERIFY(browse != buttons.cend());
        const auto previous = QCoreApplication::testAttribute(Qt::AA_DontUseNativeDialogs);
        bool usesQtDialog = false;
        bool disabledBeforeConstruction = false;
        bool attributeRestored = false;
        QTimer timer;
        timer.setSingleShot(true);
        connect(&timer, &QTimer::timeout, &window, [&] {
            auto *modal = QApplication::activeModalWidget();
            if (auto *dialog = qobject_cast<QFileDialog *>(modal)) {
                disabledBeforeConstruction = construction.nativeDisabledWhenCreated(dialog);
                usesQtDialog = dialog->testOption(QFileDialog::DontUseNativeDialog);
                attributeRestored = QCoreApplication::testAttribute(Qt::AA_DontUseNativeDialogs) == previous;
                dialog->selectFile(path);
                QMetaObject::invokeMethod(dialog, "accept");
                if (dialog->isVisible())
                    dialog->reject();
            } else if (auto *dialog = qobject_cast<QDialog *>(modal)) {
                dialog->reject();
            }
        });
        timer.start(0);
        QTest::mouseClick(*browse, Qt::LeftButton);
        QVERIFY(usesQtDialog);
        QVERIFY(disabledBeforeConstruction);
        QVERIFY(attributeRestored);
    };

    const auto pcap = fixture("small.pcap");
    const auto folder = QFileInfo(pcap).absolutePath();
    choose("PCAP", pcap);
    QCOMPARE(window.findChild<QLineEdit *>("experimentPcap")->text(), pcap);
    auto *workspace = window.findChild<QLineEdit *>("experimentWorkspace");
    workspace->setText(QFileInfo(folder).absolutePath());
    choose("Results folder", folder);
    QCOMPARE(workspace->text(), folder);
}

void ExperimentsTest::keyboardRunOpensIdenticalCliScoresAndSelectsTimelineObservation() {
    QTemporaryDir root;
    ExperimentsWindow window;
    configure(window, root.path());
    window.show();
    run(window, "small.pcap");
    QTRY_VERIFY2(status(window).startsWith("Complete"), qPrintable(status(window)));

    auto *table = window.findChild<QTableView *>("observationTable");
    QCOMPARE(table->model()->rowCount(), 5);
    const auto report = experiments::readObject(QDir(runPath(window)).filePath("run.json"));
    QVERIFY(report.has_value());
    QProcess cli;
    cli.start(qEnvironmentVariable("ADS_EXPERIMENT_EVAL"),
              {"score", "--pcap", fixture("small.pcap"), "--capture", report->value("capture_id").toString(),
               "--profile", window.findChild<QLineEdit *>("experimentProfile")->text(), "--output",
               root.filePath("cli"), "--packets"});
    QVERIFY(cli.waitForFinished());
    QCOMPARE(cli.exitCode(), 0);
    const auto peer = experiments::readObject(root.filePath("cli/run.json"));
    QVERIFY(peer.has_value());
    for (const auto *key : {"score_sha256", "thresholds", "counts"})
        QCOMPARE(report->value(key), peer->value(key));
    QFile guiScores(QDir(runPath(window)).filePath("scores.jsonl")),
        cliScores(root.filePath("cli/scores.jsonl"));
    QVERIFY(guiScores.open(QIODevice::ReadOnly));
    QVERIFY(cliScores.open(QIODevice::ReadOnly));
    const auto exported = guiScores.readAll();
    QCOMPARE(exported, cliScores.readAll());

    auto *timeline = window.findChild<QWidget *>("experimentTimeline");
    auto *details = window.findChild<QPlainTextEdit *>("observationDetails");
    timeline->repaint();
    // Both PST points open at the left edge with the same timestamp.
    const auto threshold = report->value("thresholds").toObject().value("pst").toDouble();
    double low = threshold;
    double high = threshold;
    const auto lines = exported.split('\n');
    for (const auto &line : lines) {
        const auto row = QJsonDocument::fromJson(line).object();
        if (row.value("detector") == QJsonValue("pst")) {
            low = std::min(low, row.value("score").toDouble());
            high = std::max(high, row.value("score").toDouble());
        }
    }
    const auto first = QJsonDocument::fromJson(lines.front()).object().value("score").toDouble();
    const int laneBottom = (timeline->height() - 28) / 2 - 10;
    const int y = laneBottom - qRound((first - low) / (high - low) * (laneBottom - 10));
    QTest::mouseClick(timeline, Qt::LeftButton, Qt::NoModifier, QPoint(72, y));
    QCOMPARE(table->currentIndex().row(), 0);
    QTRY_VERIFY(details->toPlainText().contains("1700000000123456789"));
    QVERIFY(details->toPlainText().contains("10.0.0.8:80"));
    table->setFocus();
    QTest::keyClick(table, Qt::Key_Down);
    QCOMPARE(table->currentIndex().row(), 1);
    QTRY_VERIFY(details->toPlainText().contains("192.168.64.3:51000 → 10.0.0.8:80"));
    table->selectRow(2);
    table->setCurrentIndex(table->model()->index(2, 0));
    QTRY_VERIFY(details->toPlainText().contains("Timeout"));
    table->setCurrentIndex(table->model()->index(4, 0));
    QTRY_VERIFY(details->toPlainText().contains("EOF"));
    QVERIFY(details->toPlainText().contains("#5"));
}

void ExperimentsTest::allRowsRemainReachableAndEmptyOrSkippedCapturesExplainCoverage() {
    QTemporaryDir root;
    ExperimentsWindow window;
    configure(window, root.path());
    window.show();
    run(window, "large.pcap");
    QTRY_VERIFY2(status(window).startsWith("Complete"), qPrintable(status(window)));
    auto *table = window.findChild<QTableView *>("observationTable");
    QVERIFY(table->model()->rowCount() > 1024);
    table->setCurrentIndex(table->model()->index(table->model()->rowCount() - 1, 0));
    QTRY_VERIFY(window.findChild<QPlainTextEdit *>("observationDetails")->toPlainText().contains("#1100"));
    auto *summary = window.findChild<QLabel *>("scoreSummary");
    run(window, "empty.pcap");
    QTRY_VERIFY(summary->text().contains("contains no records"));
    QCOMPARE(table->model()->rowCount(), 0);
    run(window, "skipped.pcap");
    QTRY_VERIFY(summary->text().contains("no eligible IPv4"));
}

void ExperimentsTest::denseTimelineRetainsRareAlertAndOldTableStaysAvailableDuringIndexing() {
    QTemporaryDir root;
    ExperimentsWindow window;
    configure(window, root.path());
    window.show();
    auto *scores = window.findChild<experiments::ScoreView *>();
    auto *table = window.findChild<QTableView *>("observationTable");
    scores->open(fixture("normal"));
    QTRY_COMPARE(table->model()->rowCount(), 5);
    scores->open(fixture("dense"));
    QCOMPARE(table->model()->rowCount(), 5);
    QTRY_VERIFY(table->model()->rowCount() > 1024);
    auto *timeline = window.findChild<QWidget *>("experimentTimeline");
    timeline->repaint();
    const auto x = 72 + qRound(double(timeline->width() - 72 - 22) * 569 / 1099);
    QTest::mouseClick(timeline, Qt::LeftButton, Qt::NoModifier, QPoint(x, 10));
    auto *details = window.findChild<QPlainTextEdit *>("observationDetails");
    QTRY_VERIFY(details->toPlainText().contains("PST #570"));
    QVERIFY(details->toPlainText().contains("Alert"));
}

void ExperimentsTest::badInputsCanBeCorrectedAndMissingPacketExportAllowsInspection() {
    QTemporaryDir root;
    ExperimentsWindow window;
    configure(window, root.path());
    window.show();
    auto *evaluator = window.findChild<QLineEdit *>("experimentEvaluator");
    evaluator->setText(root.filePath("missing"));
    run(window, "small.pcap");
    QVERIFY(status(window).contains("ads_eval is unavailable"));
    configure(window, fixture("broken.pcap"));
    run(window, "small.pcap");
    QVERIFY(status(window).contains("Cannot create the results folder"));
    configure(window, root.path());
    auto *profile = window.findChild<QLineEdit *>("experimentProfile");
    const auto normalProfile = profile->text();
    profile->setText(root.path());
    run(window, "small.pcap");
    QTRY_VERIFY(status(window).contains("ads.settings"));
    profile->setText(normalProfile);
    run(window, "broken.pcap");
    QTRY_VERIFY(status(window).startsWith("Failed"));
    QVERIFY(status(window).contains("broken.pcap"));
    run(window, "small.pcap");
    QTRY_VERIFY2(status(window).startsWith("Complete"), qPrintable(status(window)));
    const auto directory = runPath(window);

    auto *view = window.findChild<QTableView *>("observationTable");
    const auto manifestPath = QDir(directory).filePath("run.json");
    auto manifest = experiments::readObject(manifestPath);
    QVERIFY(manifest.has_value());
    QVERIFY(QFile::remove(QDir(directory).filePath("packets.jsonl")));
    manifest->insert("packets_exported", false);
    QVERIFY(experiments::writeObject(manifestPath, *manifest).has_value());
    auto *history = window.findChild<QComboBox *>("runHistory");
    const auto buttons = window.findChildren<QPushButton *>();
    auto found = std::find_if(buttons.cbegin(), buttons.cend(),
                              [](auto *button) { return button->text() == "View run"; });
    QVERIFY(found != buttons.cend());
    history->setCurrentIndex(history->count() - 1);
    (*found)->click();
    QTRY_COMPARE(view->model()->rowCount(), 5);
    view->setCurrentIndex(view->model()->index(0, 0));
    auto *details = window.findChild<QPlainTextEdit *>("observationDetails");
    QTRY_VERIFY(details->toPlainText().contains("no packet metadata export"));

    manifest->insert("format_version", 99);
    QVERIFY(experiments::writeObject(manifestPath, *manifest).has_value());
    (*found)->click();
    QTRY_VERIFY(window.findChild<QLabel *>("scoreSummary")->text().contains("Unsupported run format"));
    QCOMPARE(view->model()->rowCount(), 0);
}

void ExperimentsTest::cancellingAndClosingStopsTheActiveProcess() {
    QTemporaryDir root;
    QFile evaluator(root.filePath("eval"));
    QVERIFY(evaluator.open(QIODevice::WriteOnly));
    evaluator.write(
        "#!/bin/sh\ntrap 'echo received-TERM; exit 1' TERM\necho ready\nwhile :; do sleep 0.1; done\n");
    evaluator.close();
    QVERIFY(
        evaluator.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner));
    ExperimentsWindow window;
    configure(window, root.path());
    window.findChild<QLineEdit *>("experimentEvaluator")->setText(evaluator.fileName());
    window.show();
    run(window, "small.pcap");
    QTRY_VERIFY(status(window).startsWith("Running"));
    QTest::qWait(100);
    click(window, "cancelExperiment");
    QTRY_VERIFY(status(window).startsWith("Interrupted"));
    auto *diagnostics = window.findChild<QPlainTextEdit *>("experimentDiagnostics");
    QVERIFY(diagnostics->toPlainText().contains("received-TERM"));
    QCOMPARE(window.findChild<QComboBox *>("runHistory")->count(), 1);
    run(window, "small.pcap");
    QTRY_VERIFY(status(window).startsWith("Running"));
    QTimer::singleShot(0, [] {
        if (auto *prompt = qobject_cast<QMessageBox *>(QApplication::activeModalWidget()))
            prompt->button(QMessageBox::Yes)->click();
    });
    window.close();
    QTRY_VERIFY(!window.isVisible());
}

namespace {
QJsonObject entry(const QString &id, const QString &filename, const QString &run, const QString &label) {
    return {{"id", id},
            {"pcap", fixture(filename)},
            {"run", run},
            {"dataset", "ciciot2023"},
            {"version", "fixture"},
            {"group", id},
            {"split", "test"},
            {"label_source", "fixture"},
            {"label_version", "1"},
            {"label", label}};
}

bool saveManifest(const QString &path, const QJsonArray &captures) {
    return experiments::writeObject(path, {{"format_version", 1}, {"captures", captures}}).has_value();
}
} // namespace

void ExperimentsTest::manifestRoundTripAndQualityDrillDown() {
    QTemporaryDir root;
    ExperimentsWindow window;
    configure(window, root.path());
    window.show();
    auto *dataset = window.findChild<experiments::DatasetView *>();
    auto *table = dataset->findChild<QTableWidget *>("datasetCaptures");
    QVERIFY(QDir().mkpath(root.filePath("moved")));
    auto normal = entry("normal", "small.pcap", fixture("normal"), "benign");
    auto missed = entry("missed", "large.pcap", fixture("missed"), "malicious");
    QVERIFY(saveManifest(root.filePath("original.json"), {normal, missed}));
    dataset->openManifest(root.filePath("original.json"));
    QTRY_COMPARE(table->rowCount(), 2);
    dataset->saveManifest(root.filePath("moved/experiment.json"));
    dataset->openManifest(root.filePath("moved/experiment.json"));
    QTRY_VERIFY(dataset->findChild<QLabel *>("datasetStatus")->text().startsWith("Manifest:"));
    QCOMPARE(dataset->snapshot().captures.at(0).toObject().value("pcap").toString(), fixture("small.pcap"));
    QCOMPARE(dataset->snapshot().captures.at(1).toObject().value("run").toString(), fixture("missed"));
    click(window, "calculateMetrics");
    QTRY_VERIFY2(status(window).startsWith("Metrics complete"), qPrintable(status(window)));
    auto *quality = window.findChild<experiments::QualityView *>();
    QVERIFY(quality->findChild<QLabel *>("qualityHeadline")->text().contains("original scenario"));
    auto *fn = quality->findChild<QPushButton *>("cellFN");
    QCOMPARE(fn->text(), "FN  1");
    fn->click();
    QTRY_VERIFY(quality->findChild<QPlainTextEdit *>("qualityUnitDetails")
                    ->toPlainText()
                    .contains("without a score"));
    auto *results = window.findChild<QTableView *>("observationTable");
    const auto links = quality->findChildren<QPushButton *>();
    auto linked = std::find_if(links.cbegin(), links.cend(),
                               [](auto *button) { return button->text().contains("linked"); });
    QVERIFY(linked != links.cend());
    (*linked)->click();
    QTRY_VERIFY(window.findChild<QLabel *>("scoreSummary")->text().contains("No valid scores"));
    QCOMPARE(results->model()->rowCount(), 0);
    quality->findChild<QComboBox *>("qualityDetector")->setCurrentIndex(1);
    auto *fp = quality->findChild<QPushButton *>("cellFP");
    QCOMPARE(fp->text(), "FP  1");
    fp->click();
    QTRY_VERIFY(quality->findChild<QPlainTextEdit *>("qualityUnitDetails")->toPlainText().contains("normal"));
    (*linked)->click();
    QTRY_COMPARE(results->model()->rowCount(), 5);
    quality->findChild<QComboBox *>("qualityDetector")->setCurrentIndex(0);

    auto zeek = entry("flows", "mixed.pcap", {}, {});
    zeek["dataset"] = "iot23";
    zeek["zeek"] = fixture("conn.log");
    QVERIFY(saveManifest(root.filePath("zeek.json"), {zeek}));
    dataset->openManifest(root.filePath("zeek.json"));
    QTRY_COMPARE(table->rowCount(), 1);
    click(window, "runDataset");
    QTRY_VERIFY2(status(window).startsWith("Batch finished"), qPrintable(status(window)));
    click(window, "calculateMetrics");
    QTRY_VERIFY2(status(window).startsWith("Metrics complete"), qPrintable(status(window)));
    const auto metricsText = quality->findChild<QPlainTextEdit *>("qualityMetrics")->toPlainText();
    QVERIFY(metricsText.contains("mixed 1"));
    QVERIFY(metricsText.contains("incomplete 1"));
    QVERIFY(quality->findChild<QLabel *>("qualityHeadline")->text().contains("TCP flow"));
}

void ExperimentsTest::batchPausesAndPreservesCompletedRuns() {
    QTemporaryDir root;
    ExperimentsWindow window;
    configure(window, root.path());
    window.show();
    auto *dataset = window.findChild<experiments::DatasetView *>();
    auto *table = dataset->findChild<QTableWidget *>("datasetCaptures");
    const auto path = root.filePath("manifest.json");
    QVERIFY(saveManifest(path, {entry("first", "small.pcap", {}, "benign"),
                                entry("broken", "broken.pcap", {}, "benign"),
                                entry("last", "skipped.pcap", {}, "malicious")}));
    dataset->openManifest(path);
    QTRY_COMPARE(table->rowCount(), 3);
    click(window, "runDataset");
    QTRY_VERIFY2(status(window).contains("broken failed"), qPrintable(status(window)));
    QCOMPARE(table->item(0, 6)->text(), "Ready");
    QCOMPARE(table->item(1, 6)->text(), "Failed");
    QCOMPARE(table->item(2, 6)->text(), "Waiting");
    const auto first = dataset->snapshot().captures.at(0).toObject();
    QVERIFY(experiments::completedRun(first));
    click(window, "calculateMetrics");
    QTRY_VERIFY(status(window).contains("Uncheck unavailable captures"));
    click(window, "retryDataset");
    QTRY_VERIFY(status(window).contains("broken failed"));
    click(window, "continueDataset");
    QTRY_VERIFY2(status(window).startsWith("Batch finished"), qPrintable(status(window)));
    QVERIFY(status(window).contains("2 / 3 complete"));
    QCOMPARE(table->item(2, 6)->text(), "Ready");

    auto other = entry("copy", "small.pcap", {}, "benign");
    other["split"] = "train";
    QVERIFY(saveManifest(path, {first, other}));
    dataset->openManifest(path);
    QTRY_COMPARE(table->rowCount(), 2);
    click(window, "runDataset");
    QTRY_VERIFY2(status(window).contains("crosses an experiment split"), qPrintable(status(window)));
}
void ExperimentsTest::performanceRunsAndImportsReports() {
    QTemporaryDir root;
    ExperimentsWindow window;
    configure(window, root.path());
    window.show();
    auto *performance = window.findChild<experiments::PerformanceView *>();
    auto *tabs = window.findChild<QTabWidget *>();
    tabs->setCurrentWidget(performance);
    window.findChild<QLineEdit *>("experimentPcap")->setText(fixture("small.pcap"));
    window.findChild<QSpinBox *>("benchmarkRepeats")->setValue(2);
    window.findChild<QLineEdit *>("benchmarkConditions")->setText("local deterministic fixture");
    click(window, "runBenchmark");
    QTRY_VERIFY2(status(window).startsWith("Benchmark complete"), qPrintable(status(window)));
    const QDir output(runPath(window));
    const auto summary = experiments::readObject(output.filePath("series.json"));
    const auto control = experiments::readObject(output.filePath("score/run.json"));
    QVERIFY(summary.has_value());
    QVERIFY(control.has_value());
    QCOMPARE(summary->value("score_sha256"), control->value("score_sha256"));
    auto *table = performance->findChild<QTableWidget *>("benchmarkTrials");
    QCOMPARE(table->rowCount(), 2);
    const auto first = experiments::readObject(output.filePath("bench-1/run.json"));
    QVERIFY(first.has_value());
    QCOMPARE(first->value("score_sha256"), summary->value("score_sha256"));
    QCOMPARE(table->item(0, 1)->text().toDouble(),
             first->value("benchmark").toObject().value("accepted_packets_per_second").toDouble());
    auto *speed = performance->findChild<QLabel *>("performanceStatus");
    const auto median = summary->value("accepted_packets_per_second").toObject().value("median");
    QVERIFY(speed->text().contains(experiments::jsonText(median)));

    const auto baseline = experiments::readBenchmarkSeries(output.absolutePath());
    QVERIFY(baseline.has_value());
    QVERIFY(experiments::compareSeries(*baseline, *baseline).isEmpty());
    auto different = *baseline;
    auto inputs = different.control.value("inputs").toObject();
    auto profile = inputs.value("profile").toArray();
    profile[0] = QJsonObject{{"sha256", "changed"}};
    inputs["profile"] = profile;
    different.control["inputs"] = inputs;
    different.control["capture_id"] = "other";
    different.summary["input"] = QJsonObject{{"sha256", "different file"}};
    auto changedBuild = different.trials.front().run.value("benchmark").toObject();
    changedBuild["measurement"] = "different cycle";
    different.trials.front().run["benchmark"] = changedBuild;
    const auto comparison = experiments::compareSeries(*baseline, different).join('\n');
    QVERIFY(comparison.contains("PCAP SHA-256 differs"));
    QVERIFY(comparison.contains("Model profile differs"));
    QVERIFY(comparison.contains("Measured cycle differs"));
    QVERIFY(comparison.contains("Capture IDs differ"));

    auto tampered = *first;
    tampered["score_sha256"] = "changed";
    QVERIFY(experiments::writeObject(output.filePath("bench-1/run.json"), tampered).has_value());
    performance->openSeries(output.absolutePath());
    QTRY_VERIFY(speed->text().startsWith("Series failed verification"));
    const auto aggregate = root.filePath("aggregate.json");
    QVERIFY(experiments::writeObject(aggregate, *summary).has_value());
    performance->openSeries(aggregate);
    QTRY_VERIFY(
        performance->findChild<QPlainTextEdit *>("seriesDetails")->toPlainText().contains("Aggregate only"));
    QCOMPARE(table->rowCount(), 0);

    const auto live = root.filePath("stand.log");
    QFile report(live);
    QVERIFY(report.open(QIODevice::WriteOnly));
    report.write("unrelated boot log\n");
    report.write(R"({"kernel":"test","paced_windows":5,"automatic_reaction":false})"
                 "\n");
    report.write(
        R"({"profile":"normal","trial":1,"sent":100,"captured":100,"processed":100,"scores":5,"kernel_losses":0,"ring_skips":0,"capture_queue_losses":0,"score_queue_losses":0,"latency_boundary":"send to SOM observer","delivery_latency":{"events":5,"median_ns":0,"p95_ns":3,"p99_ns":4}})"
        "\n");
    report.write(
        R"({"profile":"overload","trial":1,"sent":512,"captured":80,"processed":40,"scores":1,"kernel_losses":2,"ring_skips":430,"capture_queue_losses":40,"score_queue_losses":1,"latency_boundary":"send to SOM observer","delivery_latency":{"events":0,"median_ns":null,"p95_ns":null,"p99_ns":null}})"
        "\n");
    report.write(
        R"({"profile":"recovery","trial":1,"sent":100,"captured":100,"processed":100,"scores":5,"kernel_losses":0,"ring_skips":0,"capture_queue_losses":0,"score_queue_losses":0,"latency_boundary":"send to SOM observer","delivery_latency":{"events":5,"median_ns":12,"p95_ns":18,"p99_ns":19}})"
        "\n");
    report.write(R"({"profile":"normal","trial":2,"sent":3,"processed":3})"
                 "\n");
    report.write(R"({"profile":"overload","trial":2,)");
    report.close();
    performance->openLiveReport(live);
    auto *phases = performance->findChild<QTableWidget *>("livePhases");
    QTRY_COMPARE(phases->rowCount(), 4);
    QCOMPARE(phases->item(0, 11)->text(), "0");
    QCOMPARE(phases->item(1, 6)->text(), "2");
    QCOMPARE(phases->item(1, 7)->text(), "430");
    QCOMPARE(phases->item(1, 8)->text(), "40");
    QCOMPARE(phases->item(1, 9)->text(), "1");
    QCOMPARE(phases->item(1, 10)->text(), "0");
    QCOMPARE(phases->item(1, 11)->text(), "Unavailable");
    QCOMPARE(phases->item(2, 1)->text(), "recovery");
    QVERIFY(performance->findChild<QLabel *>("liveReportStatus")
                ->text()
                .contains("Repeat 2 is missing overload"));
    QVERIFY(performance->findChild<QPlainTextEdit *>("liveDetails")
                ->toPlainText()
                .contains("send to SOM observer"));
    const auto exported = qEnvironmentVariable("ADS_EXPERIMENT_VM_REPORT");
    if (!exported.isEmpty()) {
        performance->openLiveReport(exported);
        QTRY_COMPARE(phases->rowCount(), 6);
        QVERIFY(performance->findChild<QPlainTextEdit *>("liveDetails")->toPlainText().contains("ADS SOM"));
    }
}

namespace {
bool writeWaitingEvaluator(const QString &path) {
    QFile evaluator(path);
    if (!evaluator.open(QIODevice::WriteOnly))
        return false;
    evaluator.write(R"(#!/bin/sh
mode="$1"
shift
while [ "$#" -gt 0 ]; do
  if [ "$1" = "--output" ]; then
    output="$2"
    break
  fi
  shift
done
mkdir -p "$output"
trap 'echo terminated > "$output/stopped"; exit 1' TERM
echo "$mode" > "$output/ready"
while :; do sleep 0.1; done
)");
    evaluator.close();
    return evaluator.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner);
}

QString firstJob(const QTemporaryDir &root, const QString &pattern) {
    const QDir directory(root.path());
    const auto matches = directory.entryList({pattern}, QDir::Dirs | QDir::NoDotAndDotDot);
    return matches.isEmpty() ? QString{} : directory.filePath(matches.front());
}
} // namespace

void ExperimentsTest::benchmarkCancellationStopsChildBeforeNextRepeat() {
    QTemporaryDir root;
    ExperimentsWindow window;
    configure(window, root.path());
    const auto evaluator = root.filePath("waiting-eval");
    QVERIFY(writeWaitingEvaluator(evaluator));
    window.findChild<QLineEdit *>("experimentEvaluator")->setText(evaluator);
    window.findChild<QLineEdit *>("experimentPcap")->setText(fixture("small.pcap"));
    click(window, "runBenchmark");
    QTRY_VERIFY(!firstJob(root, "*-benchmark-*").isEmpty());
    const QDir series(firstJob(root, "*-benchmark-*"));
    QTRY_VERIFY(series.exists("score/ready"));
    click(window, "cancelExperiment");
    QTRY_VERIFY2(status(window).startsWith("Benchmark cancelled"), qPrintable(status(window)));
    QVERIFY(series.exists("score/stopped"));
    QVERIFY(!series.exists("bench-1"));
    QVERIFY(!series.exists("series.json"));
}

void ExperimentsTest::cancellingBatchLeavesLaterCapturesUnstarted() {
    QTemporaryDir root;
    ExperimentsWindow window;
    configure(window, root.path());
    const auto evaluator = root.filePath("waiting-eval");
    QVERIFY(writeWaitingEvaluator(evaluator));
    window.findChild<QLineEdit *>("experimentEvaluator")->setText(evaluator);
    auto *dataset = window.findChild<experiments::DatasetView *>();
    const auto path = root.filePath("manifest.json");
    QVERIFY(saveManifest(
        path, {entry("first", "small.pcap", {}, "benign"), entry("last", "large.pcap", {}, "malicious")}));
    dataset->openManifest(path);
    auto *table = dataset->findChild<QTableWidget *>("datasetCaptures");
    QTRY_COMPARE(table->rowCount(), 2);
    click(window, "runDataset");
    QCOMPARE(status(window), "Preparing the batch profile and manifest…");
    click(window, "cancelExperiment");
    QTRY_VERIFY(status(window).startsWith("Batch cancelled"));
    QVERIFY(!firstJob(root, "*-batch-*").isEmpty());
    const QDir cancelled(firstJob(root, "*-batch-*"));
    QVERIFY(cancelled.entryList({"capture-*"}, QDir::Dirs).isEmpty());

    QTemporaryDir active;
    window.findChild<QLineEdit *>("experimentWorkspace")->setText(active.path());
    click(window, "runDataset");
    QTRY_VERIFY(status(window).contains("Running first"));
    const QDir batch(firstJob(active, "*-batch-*"));
    QTRY_COMPARE(batch.entryList({"capture-*"}, QDir::Dirs).size(), 1);
    const QDir run(batch.filePath(batch.entryList({"capture-*"}, QDir::Dirs).front()));
    QTRY_VERIFY(run.exists("ready"));
    click(window, "cancelExperiment");
    QTRY_VERIFY(status(window).startsWith("Batch cancelled"));
    QVERIFY(run.exists("stopped"));
    QCOMPARE(batch.entryList({"capture-*"}, QDir::Dirs).size(), 1);
    QCOMPARE(table->item(0, 6)->text(), "Cancelled");
    QCOMPARE(table->item(1, 6)->text(), "Cancelled");
}

QTEST_MAIN(ExperimentsTest)
#include "test_experiments.moc"
