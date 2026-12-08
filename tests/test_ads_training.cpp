#include "Detection/domain/reaction_target.h"
#include "Runtime/adapters/capture_detection.h"
#include "Runtime/compose.h"
#include "Runtime/compose_adapters.h"
#include "ADS/widgets/rules/addruleform.h"
#include "ADS/widgets/settings/ads_settings_dialog.h"
#include "ADS/widgets/alerts/alert_table.h"
#include "ADS/widgets/alerts/anomaly_frame.h"
#include "Detection/application/detector_training.h"
#include "ADS/widgets/training/learning_flow_dialog.h"
#include "ADS/widgets/training/learning_tcp_dialog.h"
#include "ADS/widgets/rules/rulesform.h"
#include "ADS/widgets/mainwindow.h"
#include "Policy/adapters/sqlite/dbmanager.h"
#include "netlink_fixture.h"
#include "registered_detector_fixture.h"
#include "runtime_client_fixture.h"
#include "receiver_files.h"
#include "receiver_packet_fixture.h"

#include <QtTest>
#include <QAbstractButton>
#include <QAction>
#include <algorithm>
#include <QCheckBox>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QPushButton>
#include <QRadioButton>
#include <QSpinBox>
#include <QStatusBar>
#include <QLockFile>
#include <type_traits>
#include <QJsonArray>
#include <QJsonDocument>
#include <QScopedValueRollback>
#include <QTableWidget>
#include <QSlider>
#include <QTimer>
#include <csignal>
#include <linux/genetlink.h>
#include <sys/resource.h>

#include "ads_widget_fixture.h"

using namespace ads_test;

class AdsTrainingTest : public QObject {
    Q_OBJECT

private slots:
    void rejectingTrainingDialogsRestoresDetection() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacketReceiver receiver;
        CaptureDetection detectors(receiver);
        FlowTraining flowTraining(detectors);
        LearningFlowDialog flow(nullptr, flowTraining);
        flow.findChild<QPushButton *>("pushButton")->click();
        flow.show();
        QTest::keyClick(&flow, Qt::Key_Escape);
        QVERIFY(!receiver.getIsLearnFlow());
        TcpTraining tcpTraining(detectors);
        LearningTcpDialog tcp(nullptr, tcpTraining);
        tcp.findChild<QPushButton *>("pushButton")->click();
        tcp.show();
        QVERIFY(tcp.close());
        QVERIFY(!receiver.getIsLearnTcp());
    }

    void settingsApplyToLiveModelsAndSurviveRestart() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles("; recorded on the test stand\n" + receiverSettings +
                                   "custom_option=retain this line\n[Site]\ntcp_anomaly_depth=6\n"));
        PacketReceiver receiver;
        const auto runtime = bindAdsApplication(receiver, nullptr);
        auto &application = *runtime;
        MainWindow window(nullptr, application);
        QTimer::singleShot(0, [] {
            auto *d = qobject_cast<AdsSettingsDialog *>(QApplication::activeModalWidget());
            if (!d) return;
            d->findChild<QSpinBox *>("spinBoxDepth")->setValue(5);
            d->findChild<QSpinBox *>("spinBoxTrainingIt")->setValue(35);
            d->findChild<QSpinBox *>("spinBoxModRadius")->setValue(2);
            d->findChild<QDoubleSpinBox *>("doubleSpinBoxAddCoeff")->setValue(.5);
            d->findChild<QDoubleSpinBox *>("doubleSpinBoxInitTrainCoeff")->setValue(.3);
            d->findChild<QDialogButtonBox *>("buttonBox")->button(QDialogButtonBox::Ok)->click();
        });
        QVERIFY(applySettingsAndWait(window));
        const auto saved = readFile("ads.settings");
        QVERIFY(saved.startsWith("; recorded on the test stand\n"));
        QVERIFY(saved.contains("custom_option=retain this line\n"));
        QVERIFY(saved.contains("[Site]\ntcp_anomaly_depth=6\n"));
        PacketReceiver restarted;
        for (auto *r : {&receiver, &restarted}) {
            QCOMPARE(r->getTcpDepth(), 5);
            const auto v = r->trainingParameters();
            QCOMPARE(v.somIterations, 35);
            QCOMPARE(v.somRadius, 2);
            QCOMPARE(v.somRate, .3);
            QCOMPARE(v.tcpFeedback, .5);
            PacketReceiverFixture packets(*r);
            TcpObservation node{};
            for (int i = 0; i < 5; ++i) {
                packets.tcp(80, false, true);
                QVERIFY(assignObservation(r->takeTcpObservation(), node));
            }
            QCOMPARE(node.states.size(), 5);
        }
    }

    void settingsUseTheSameLimitsInTheDialogAndAfterRestart() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacketReceiver live;
        const auto runtime = bindAdsApplication(live, nullptr);
        auto &application = *runtime;
        MainWindow window(nullptr, application);
        QTimer::singleShot(0, [] {
            auto *dialog = qobject_cast<AdsSettingsDialog *>(QApplication::activeModalWidget());
            if (!dialog) return;
            dialog->findChild<QSpinBox *>("spinBoxStreamSize")->setValue(250);
            dialog->findChild<QSpinBox *>("spinBoxAnomalyThr")->setValue(6);
            dialog->findChild<QSpinBox *>("spinBoxFlowAnomTh")->setValue(100);
            dialog->findChild<QDialogButtonBox *>("buttonBox")->button(QDialogButtonBox::Ok)->click();
        });
        QVERIFY(applySettingsAndWait(window));
        PacketReceiver restarted;
        QCOMPARE(live.flowWindowPacketLimit(), 250);
        QCOMPARE(restarted.flowWindowPacketLimit(), live.flowWindowPacketLimit());
        QCOMPARE(restarted.getTcpAnomalyLimit(), 6);
        QCOMPARE(restarted.getFlowAnomalyLimit(), 100);
        PacketReceiverFixture packet(live);
        packet.tcp(80, true, false);
        application.pollTcp();
        QCOMPARE(window.findChild<QTableWidget *>("tableWidgetTCPDetAnom")->rowCount(), 1);
    }

    void settingsWriteFailureLeavesTheLiveReceiverUnchanged() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacketReceiver live;
        const auto runtime = bindAdsApplication(live, nullptr);
        auto &application = *runtime;
        MainWindow window(nullptr, application);
        QVERIFY(QFile::remove("ads.settings"));
        QVERIFY(QDir().mkdir("ads.settings"));
        QTimer::singleShot(0, [] {
            auto *dialog = qobject_cast<AdsSettingsDialog *>(QApplication::activeModalWidget());
            if (!dialog) return;
            dialog->findChild<QSpinBox *>("spinBoxStreamSize")->setValue(250);
            dialog->findChild<QDialogButtonBox *>("buttonBox")->button(QDialogButtonBox::Ok)->click();
        });
        QVERIFY(QMetaObject::invokeMethod(&window, "showSettings"));
        QCOMPARE(live.flowWindowPacketLimit(), 20);
        QTRY_VERIFY(window.statusBar()->currentMessage().contains("Could not save"));
    }

    void settingsAcceptanceWritesValuesAndCancellationKeepsThem() {
        detection::Settings settings{3, 42, detection::TcpReactionPorts::Source, false, 40, 63, true, {}};
        AdsSettingsDialog dialog(nullptr, settings, SomTrainingSample::maximumWindow);
        QVERIFY(dialog.findChild<QRadioButton *>("radioButtonBlockOut")->isChecked());
        QCOMPARE(dialog.findChild<QSpinBox *>("spinBoxDepth")->value(), 3);
        QCOMPARE(dialog.findChild<QSpinBox *>("spinBoxFlowAnomTh")->value(), 63);
        dialog.findChild<QSpinBox *>("spinBoxDepth")->setValue(5);
        dialog.findChild<QSpinBox *>("spinBoxAnomalyThr")->setValue(58);
        dialog.findChild<QSpinBox *>("spinBoxFlowAnomTh")->setValue(77);
        dialog.findChild<QSpinBox *>("spinBoxStreamSize")->setValue(65);
        dialog.findChild<QCheckBox *>("checkBoxTCPGenRule")->setChecked(true);
        dialog.findChild<QCheckBox *>("checkBoxGenRuleFlow")->setChecked(false);
        dialog.findChild<QRadioButton *>("radioButtonBlockInc")->click();
        dialog.findChild<QDialogButtonBox *>("buttonBox")->button(QDialogButtonBox::Ok)->click();
        QCOMPARE(dialog.result(), int(QDialog::Accepted));
        QCOMPARE(settings.tcpDepth, 5);
        QCOMPARE(settings.tcpThreshold, 58);
        QCOMPARE(settings.tcpDropPorts, detection::TcpReactionPorts::Destination);
        QCOMPARE(settings.flowThreshold, 77);
        QCOMPARE(settings.flowWindow, 65);
        QVERIFY(settings.tcpRules);
        QVERIFY(!settings.flowRules);

        AdsSettingsDialog cancelled(nullptr, settings, SomTrainingSample::maximumWindow);
        cancelled.findChild<QSpinBox *>("spinBoxDepth")->setValue(6);
        cancelled.findChild<QDialogButtonBox *>("buttonBox")->button(QDialogButtonBox::Cancel)->click();
        QCOMPARE(cancelled.result(), int(QDialog::Rejected));
        QCOMPARE(settings.tcpDepth, 5);
    }

    void flowLearningDialogTransitionsBetweenStartStopAndEmptySave() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        std::srand(1729);
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacketReceiver receiver;
        CaptureDetection detectors(receiver);
        FlowTraining training(detectors);
        LearningFlowDialog dialog(nullptr, training);
        auto *start = dialog.findChild<QPushButton *>("pushButton");
        auto *stop = dialog.findChild<QPushButton *>("pushButton_2");
        auto *save = dialog.findChild<QPushButton *>("pushButton_3");
        QVERIFY(start->isEnabled());
        QVERIFY(!stop->isEnabled());
        QVERIFY(!save->isEnabled());
        dialog.findChild<QSlider *>("horizontalSlider")->setValue(42);
        QCOMPARE(dialog.findChild<QLabel *>("label_5")->text(), QString("42"));
        start->click();
        QVERIFY(receiver.getIsLearnFlow());
        QVERIFY(!start->isEnabled());
        QVERIFY(stop->isEnabled());
        stop->click();
        QVERIFY(!receiver.getIsLearnFlow());
        QVERIFY(start->isEnabled());
        QVERIFY(save->isEnabled());
        QString text;
        answerMessageBox(QMessageBox::Ok, &text);
        save->click();
        QCOMPARE(text, QString("Null training set!"));
    }

    void tcpLearningDialogUsesSelectedProtocolAndConfirmsCancellation() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        std::srand(1729);
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacketReceiver receiver;
        CaptureDetection detectors(receiver);
        TcpTraining training(detectors);
        LearningTcpDialog dialog(nullptr, training);
        auto *start = dialog.findChild<QPushButton *>("pushButton");
        auto *stop = dialog.findChild<QPushButton *>("pushButton_2");
        auto *close = dialog.findChild<QPushButton *>("pushButton_3");
        QVERIFY(!stop->isEnabled());
        dialog.findChild<QRadioButton *>("radioButton_3")->click();
        start->click();
        QVERIFY(receiver.getIsLearnTcp());
        QVERIFY(!dialog.findChild<QRadioButton *>("radioButton")->isEnabled());
        QVERIFY(!dialog.findChild<QRadioButton *>("learnHttps")->isEnabled());
        QVERIFY(receiver.packCanLearned(22, 50000));
        QVERIFY(!receiver.packCanLearned(80, 50000));
        QVERIFY(!start->isEnabled());
        QVERIFY(stop->isEnabled());
        answerMessageBox(QMessageBox::Cancel);
        close->click();
        QVERIFY(receiver.getIsLearnTcp());
        answerMessageBox();
        close->click();
        QVERIFY(!receiver.getIsLearnTcp());
    }

    void flowLearningSavesDimensionAndMetricsInFileOrder() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        std::srand(1729);
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacketReceiver receiver;
        PacketReceiverFixture packet(receiver);
        receiver.setFlowWindowPacketLimit(2);
        CaptureDetection detectors(receiver);
        FlowTraining training(detectors);
        LearningFlowDialog dialog(nullptr, training);
        dialog.findChild<QSlider *>("horizontalSlider")->setValue(42);
        dialog.findChild<QRadioButton *>("radioButton_5")->setChecked(true);
        dialog.findChild<QPushButton *>("pushButton")->click();
        QVERIFY(!dialog.findChild<QSlider *>("horizontalSlider")->isEnabled());
        packet.udp();
        packet.icmpEcho();
        dialog.findChild<QPushButton *>("pushButton_2")->click();
        answerMessageBox();
        dialog.findChild<QPushButton *>("pushButton_3")->click();
        const auto tokens = readFile("flow.samples").simplified().split(' ');
        QCOMPARE(tokens, (QList<QByteArray>{"8", "#window", "2", "42", "56", "1", "50", "0", "0", "50", "1", "0"}));
    }

    void tcpLearningAppendsRecordedStateToProtocolFile() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        std::srand(1729);
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacketReceiver receiver;
        PacketReceiverFixture packet(receiver);
        CaptureDetection detectors(receiver);
        TcpTraining training(detectors);
        LearningTcpDialog dialog(nullptr, training);
        dialog.findChild<QRadioButton *>("radioButton")->setChecked(true);
        dialog.findChild<QRadioButton *>("radioButton_6")->setChecked(true);
        dialog.findChild<QPushButton *>("pushButton")->click();
        packet.tcp(80, true, false);
        answerMessageBox();
        dialog.findChild<QPushButton *>("pushButton_2")->click();
        QVERIFY(!receiver.getIsLearnTcp());
        QCOMPARE(readFile("http.samples"), QByteArray("12121212\n21212121\n1\n"));
    }

    void replacingTcpTrainingRequiresAtLeastOneObservedTransition() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacketReceiver receiver;
        PacketReceiverFixture packets(receiver);
        const auto previous = readFile("http.samples");
        CaptureDetection detectors(receiver);
        TcpTraining training(detectors);
        LearningTcpDialog dialog(nullptr, training);
        dialog.findChild<QRadioButton *>("radioButton")->setChecked(true);
        dialog.findChild<QRadioButton *>("radioButton_5")->setChecked(true);
        dialog.findChild<QPushButton *>("pushButton")->click();
        packets.tcp(80, true, false);
        answerMessageBox();
        dialog.findChild<QPushButton *>("pushButton_2")->click();
        QCOMPARE(readFile("http.samples"), previous);
    }

    void tcpLearningKeepsThePreviousFileAndAllowsRetryAfterAWriteFailure() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacketReceiver receiver;
        PacketReceiverFixture packet(receiver);
        CaptureDetection detectors(receiver);
        TcpTraining training(detectors);
        LearningTcpDialog dialog(nullptr, training);
        dialog.findChild<QRadioButton *>("radioButton")->setChecked(true);
        dialog.findChild<QRadioButton *>("radioButton_5")->setChecked(true);
        const auto original = readFile("http.samples");
        dialog.findChild<QPushButton *>("pushButton")->click();
        packet.tcp(80, true, false);
        for (int i = 0; i < 11; ++i)
            packet.tcp(80, false, true);

        rlimit previous{};
        QCOMPARE(getrlimit(RLIMIT_FSIZE, &previous), 0);
        const rlimit limited{1, previous.rlim_max};
        const auto previousHandler = std::signal(SIGXFSZ, SIG_IGN);
        const int limitedOk = setrlimit(RLIMIT_FSIZE, &limited);
        QString message;
        answerMessageBox(QMessageBox::Ok, &message);
        auto *save = dialog.findChild<QPushButton *>("pushButton_2");
        save->click();
        const int restored = setrlimit(RLIMIT_FSIZE, &previous);
        std::signal(SIGXFSZ, previousHandler);

        QCOMPARE(limitedOk, 0);
        QCOMPARE(restored, 0);
        QVERIFY(!message.isEmpty());
        QCOMPARE(readFile("http.samples"), original);
        QVERIFY(save->isEnabled());
        answerMessageBox();
        save->click();
        Samples saved;
        QString epoch;
        QCOMPARE(saved.loadFromFile("http.samples", &epoch), 1);
        QVERIFY(!epoch.isEmpty());
        QVERIFY(saved.getSample(0) == "122222222222");
        int length = -1;
        QVERIFY(receiver.getLearningStrings(detection::LearnProtocol::Http, &length).isEmpty());
        QCOMPARE(length, 0);
    }

    void trainingFromScratchPreventsOldFeedbackFromBeingReplayed() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacketReceiver receiver;
        QVERIFY(!receiver.saveTcpFeedback("0", detection::TcpPredictor::Http));
        const auto oldFeedback = readFile("http.feedback");
        QVERIFY(!oldFeedback.isEmpty());
        PacketReceiverFixture packets(receiver);
        CaptureDetection detectors(receiver);
        TcpTraining training(detectors);
        LearningTcpDialog dialog(nullptr, training);
        dialog.findChild<QRadioButton *>("radioButton")->setChecked(true);
        dialog.findChild<QRadioButton *>("radioButton_5")->setChecked(true);
        dialog.findChild<QPushButton *>("pushButton")->click();
        packets.tcp(80, true, false);
        for (int i = 0; i < 10; ++i)
            packets.tcp(80, false, true);
        answerMessageBox();
        dialog.findChild<QPushButton *>("pushButton_2")->click();
        QCOMPARE(readFile("http.feedback"), oldFeedback);
        PacketReceiver withOldFeedback;
        QVERIFY(QFile::remove("http.feedback"));
        PacketReceiver withoutFeedback;
        auto score = [](PacketReceiver &model) {
            PacketReceiverFixture incoming(model);
            incoming.tcp(80, false, false);
            TcpObservation event{};
            return assignObservation(model.takeTcpObservation(), event) ? event.anomaly : -1.;
        };
        const double withOld = score(withOldFeedback);
        QVERIFY(withOld > 40.);
        QCOMPARE(withOld, score(withoutFeedback));
    }
};

QTEST_MAIN(AdsTrainingTest)
#include "test_ads_training.moc"
