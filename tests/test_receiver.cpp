#include "receiver_packet_fixture.h"
#include "receiver_files.h"
#include "protocol_labels.h"

#include <QHostAddress>
#include <QtTest>
#include <cmath>
#include <limits>

namespace {
thread_local int startsBeforeFailure = -1;
}

extern "C" {
void __real__ZN9StdThread5startESt8functionIFvvEE(StdThread *, std::function<void()>);

void __wrap__ZN9StdThread5startESt8functionIFvvEE(StdThread *thread, std::function<void()> start) {
    if (startsBeforeFailure == 0) {
        startsBeforeFailure = -1;
        throw std::system_error(EAGAIN, std::generic_category());
    }
    if (startsBeforeFailure > 0)
        --startsBeforeFailure;
    __real__ZN9StdThread5startESt8functionIFvvEE(thread, std::move(start));
}
}

class ReceiverTest : public QObject {
    Q_OBJECT

private slots:
    void failedCaptureWorkerStartupStopsTheWorkerThatAlreadyStarted() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        QVERIFY(writeFile("readerd.conf", "max_buffer_memory=8192\nlogging=off\n"));
        PacksReceiver receiver;
        startsBeforeFailure = 1;
        receiver.run();
        QCOMPARE(startsBeforeFailure, -1);
        QVERIFY(receiver.captureError().contains("Cannot start packet capture workers"));
        receiver.stop();
    }

    void malformedCaptureSettingsAreReportedBeforeWorkerStartup_data() {
        QTest::addColumn<QByteArray>("setting");
        QTest::newRow("buffer-size") << QByteArray("max_buffer_memory=100oops");
        QTest::newRow("negative-poll-delay") << QByteArray("buffer_delay=-1");
        QTest::newRow("excessive-poll-delay") << QByteArray("buffer_delay=60001");
        QTest::newRow("unknown-option") << QByteArray("buffer_dealy=10");
        QTest::newRow("logging") << QByteArray("logging=unknown");
    }

    void malformedCaptureSettingsAreReportedBeforeWorkerStartup() {
        QFETCH(QByteArray, setting);
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        QVERIFY(writeFile("readerd.conf", setting + '\n'));
        PacksReceiver receiver;
        receiver.run();
        const auto key = QString::fromLatin1(setting.left(setting.indexOf('=')));
        QVERIFY2(receiver.captureError().contains(key), qPrintable(receiver.captureError()));
    }

    void settingsRejectOutOfRangeValuesAndKeepDefaults() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        std::srand(1729);
        QVERIFY(writeReceiverFiles(
            "tcp_anomaly_depth=8\n"
            "tcp_anomaly_limit=101\n"
            "tcp_generate_rules=false\n"
            "tcp_drop_ports=9\n"
            "flow_packs_max_count=4\n"
            "flow_min_count_packs_in_conn=-2\n"
            "flow_anomaly_limit=120\n"
            "flow_generate_rules=true\n"));
        PacksReceiver receiver;
        QCOMPARE(receiver.getTcpDepth(), 4);
        QCOMPARE(receiver.getTcpAnomalyLimit(), 40);
        QCOMPARE(receiver.getTcpDropPorts(), TCP_DROP_ALL_PORTS);
        QVERIFY(!receiver.getTcpGenerateRules());
        QCOMPARE(receiver.getFlowPacksMaxCount(), 30);
        QCOMPARE(receiver.getFlowMinCountPacksInConn(), 2);
        QCOMPARE(receiver.getFlowAnomalyLimit(), 30);
        QVERIFY(receiver.getFlowGenerateRules());
        QVERIFY(!receiver.getIsLearnTcp());
        QVERIFY(!receiver.getIsLearnFlow());
        QVERIFY(receiver.getSOM());
        QVERIFY(!readFile("http.dot").isEmpty());

        receiver.start();
        receiver.wait(); // Missing readerd.conf returns before the device is opened.
    }

    void missingSettingsAndTrainingFilesLeaveTheReceiverUsable() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        QVERIFY(QFile::remove("ads.settings"));
        QVERIFY(QFile::remove("http.samples"));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packet(receiver);
        QCOMPARE(receiver.getTcpDepth(), 4);
        QCOMPARE(receiver.getFlowPacksMaxCount(), 30);
        QVERIFY(!receiver.getTcpGenerateRules());
        QVERIFY(receiver.tcpModelError().contains("http"));
        packet.tcp(80, true, false);
        AnomalyNodeTCP anomaly{};
        QVERIFY(!receiver.getTcpAnomalyFromQueue(&anomaly));
        packet.tcp(22, true, false);
        QVERIFY(receiver.getTcpAnomalyFromQueue(&anomaly));
        QVERIFY(std::isfinite(anomaly.anomaly));
    }

    void invalidSomDisablesFlowScoresButKeepsTcpAndCollectionWorking() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        QVERIFY(writeFile("flow.samples", "2\n75 0 1\n"));
        PacksReceiver receiver;
        QVERIFY(receiver.flowModelError().contains("eight"));
        PacksReceiverPacketFixture packets(receiver);
        receiver.setFlowPacksMaxCount(1);
        packets.tcp(80, true, false);
        AnomalyNodeTCP tcp{};
        AnomalyNodeFlow flow{};
        QVERIFY(receiver.getTcpAnomalyFromQueue(&tcp));
        QVERIFY(!receiver.getFlowAnomalyFromQueue(&flow));
        receiver.setIsLearnFlow(true);
        packets.udp();
        auto samples = receiver.getFlowLearningSamplesFromQueue();
        QCOMPARE(samples.size(), 1);
        qDeleteAll(samples);
    }

    void resetAndReopenedTupleCountAsTwoLowActivitySessions() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        auto settings = receiverSettings;
        settings.replace("flow_min_count_packs_in_conn=0", "flow_min_count_packs_in_conn=2");
        QVERIFY(writeReceiverFiles(settings));
        PacksReceiver receiver;
        receiver.setFlowPacksMaxCount(2);
        PacksReceiverPacketFixture packets(receiver);
        packets.tcp(80, false, false, true, true);
        packets.tcp(80, true, false);
        AnomalyNodeFlow flow{};
        QVERIFY(receiver.getFlowAnomalyFromQueue(&flow));
        QCOMPARE(flow.flow_new_tcp_conn_count, 1);
        QCOMPARE(flow.flow_low_active_conn_count, 100.);
    }

    void distinctSourcesAreLocalToEachWindow() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packet(receiver);
        receiver.setFlowPacksMaxCount(2);
        for (int window = 0; window < 2; ++window) {
            packet.udp("10.0.0.8", "192.168.10.1");
            packet.udp("10.0.0.8", "192.168.10.1");
            AnomalyNodeFlow flow{};
            QVERIFY(receiver.getFlowAnomalyFromQueue(&flow));
            QCOMPARE(flow.flow_diff_ip_src_count, 1);
        }
    }

    void inactiveConnectionsFromPreviousWindowsDoNotDiluteActivity() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        auto settings = receiverSettings;
        settings.replace("flow_min_count_packs_in_conn=0", "flow_min_count_packs_in_conn=2");
        QVERIFY(writeReceiverFiles(settings));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packet(receiver);
        receiver.setFlowPacksMaxCount(2);
        AnomalyNodeFlow flow{};
        packet.udp("10.0.0.1");
        packet.udp("10.0.0.2");
        QVERIFY(receiver.getFlowAnomalyFromQueue(&flow));
        packet.udp("10.0.0.3");
        packet.udp("10.0.0.3");
        QVERIFY(receiver.getFlowAnomalyFromQueue(&flow));
        QCOMPARE(flow.flow_low_active_conn_count, 0.);
    }

    void truncatedLargeDatagramUsesTheOriginalIpv4Length() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        receiver.setFlowPacksMaxCount(2);
        PacksReceiverPacketFixture packets(receiver);
        packets.datagram(2000);
        packets.datagram(2200);
        AnomalyNodeFlow flow{};
        QVERIFY(receiver.getFlowAnomalyFromQueue(&flow));
        QCOMPARE(flow.flow_big_count, 1);
        QCOMPARE(flow.flow_size_average, 2100.);
    }

    void usesCaptureLengthForATcpAggregateTooLargeForTheIpv4LengthField() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        receiver.setFlowPacksMaxCount(1);
        PacksReceiverPacketFixture packets(receiver);
        packets.largeTcpAggregate(0);
        AnomalyNodeTCP tcp{};
        QVERIFY(!receiver.getTcpAnomalyFromQueue(&tcp));
        packets.largeTcpAggregate(90000);
        QVERIFY(receiver.getTcpAnomalyFromQueue(&tcp));
        QCOMPARE(tcp.src_port, 80);
        AnomalyNodeFlow flow{};
        QVERIFY(receiver.getFlowAnomalyFromQueue(&flow));
        QCOMPARE(flow.flow_size_average, 90000.);
        QCOMPARE(flow.flow_big_count, 1);
    }

    void midstreamAckTuplesDoNotCountAsNewTcpConnectionsOrSuggestBlockingTcp() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packets(receiver);
        for (int i = 0; i < 20; ++i)
            packets.tcp(8000 + i, false, true);
        AnomalyNodeFlow flow{};
        QVERIFY(receiver.getFlowAnomalyFromQueue(&flow));
        QCOMPARE(flow.flow_new_tcp_conn_count, 0);
        QCOMPARE(flow.target.protocol, 0u);
        for (int i = 0; i < 20; ++i)
            packets.tcp(8000 + i, true, false);
        QVERIFY(receiver.getFlowAnomalyFromQueue(&flow));
        QCOMPARE(flow.flow_new_tcp_conn_count, 20);
        QCOMPARE(flow.target.protocol, 1u);
    }

    void learningStartsAndStopsAtNewFlowWindowBoundaries() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packets(receiver);
        for (int i = 0; i < 10; ++i)
            packets.udp();
        packets.publishUpTo(1);
        receiver.setCurFlowAnomaly(90.);
        receiver.setIsLearnFlow(true);
        packets.udp("10.0.0.8", "192.168.64.3", 1); // published before the mode change
        for (int i = 0; i < 10; ++i)
            packets.icmpEcho();
        const auto partial = receiver.getFlowLearningSamplesFromQueue();
        const bool producedEarly = !partial.isEmpty();
        qDeleteAll(partial);
        QVERIFY(!producedEarly);
        for (int i = 0; i < 10; ++i)
            packets.icmpEcho();
        const auto samples = receiver.getFlowLearningSamplesFromQueue();
        QCOMPARE(samples.size(), 1);
        std::unique_ptr<SampleSom> sample(samples.first());
        QCOMPARE(sample->getAnomaly(), 90.);
        QCOMPARE(sample->getKoeff(2), 100.);
        QCOMPARE(sample->getKoeff(5), 0.);
        packets.icmpEcho();
        receiver.setIsLearnFlow(false);
        for (int i = 0; i < 20; ++i)
            packets.udp();
        AnomalyNodeFlow flow{};
        QVERIFY(receiver.getFlowAnomalyFromQueue(&flow));
        QCOMPARE(flow.flow_udp_count, 100.);
        QCOMPARE(flow.flow_icmp_count, 0.);
    }

    void slowConsumerGetsBoundedQueuesWithTheLatestResults() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        receiver.setFlowPacksMaxCount(1);
        PacksReceiverPacketFixture packets(receiver);
        for (int i = 0; i < int(PacksReceiver::anomalyQueueLimit) + 10; ++i)
            packets.tcp(8000 + i, false, true);
        AnomalyNodeTCP tcp{};
        AnomalyNodeFlow flow{};
        for (int i = 0; i < int(PacksReceiver::anomalyQueueLimit); ++i) {
            QVERIFY(receiver.getTcpAnomalyFromQueue(&tcp));
            QCOMPARE(tcp.src_port, 8010 + i);
            QVERIFY(receiver.getFlowAnomalyFromQueue(&flow));
        }
        QVERIFY(!receiver.getTcpAnomalyFromQueue(&tcp));
        QVERIFY(!receiver.getFlowAnomalyFromQueue(&flow));
        QCOMPARE(receiver.droppedAnomalyCount(), quint64(20));
    }

    void tcpResetAndIdleExpiryStartFreshSequencesAndKeepTrainingData() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packets(receiver);
        receiver.setIsLearnTcp(true, LEARN_HTTP);
        packets.tcp(80, true, false, true, false, false, 100);
        packets.tcp(80, false, true, false, true, false, 0,
                    "10.0.0.8", "192.168.64.3", 0, 101);
        packets.tcp(80, true, false, true, false, false, 100);
        packets.advance(std::chrono::minutes(6));
        packets.tcp(80, false, true);
        receiver.setIsLearnTcp(false, LEARN_HTTP);
        int length = 0;
        QCOMPARE(receiver.getLearningStrings(LEARN_HTTP, &length),
                 (QList<QByteArray>{"1:", "1"}));
    }

    void tcpSessionCapacityRecoversAfterIdleSessionsExpire() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        receiver.setFlowPacksMaxCount(300);
        receiver.setIsLearnTcp(true, LEARN_HTTP);
        PacksReceiverPacketFixture packets(receiver);
        constexpr int sessionLimit = 100000;
        for (int i = 0; i <= sessionLimit; ++i) {
            const auto source = QHostAddress(0x0a000000u + i).toString().toLatin1();
            packets.tcp(80, true, false, true, false, false, 1, source.constData());
        }
        receiver.setFlowPacksMaxCount(2);
        receiver.setIsLearnFlow(true);
        packets.tcp(80, true, false, true, false, false, 1, "10.10.0.1");
        packets.tcp(80, false, true, true, false, false, 2, "10.10.0.1");
        const auto flows = receiver.getFlowLearningSamplesFromQueue();
        QCOMPARE(flows.size(), 1);
        QCOMPARE(flows.first()->getKoeff(4), 1.);
        qDeleteAll(flows);
        packets.advance(std::chrono::minutes(6));
        packets.tcp(80, true, false, true, false, false, 3, "10.10.0.1");
        receiver.setIsLearnTcp(false, LEARN_HTTP);
        int longest = 0;
        QCOMPARE(receiver.getLearningStrings(LEARN_HTTP, &longest).size(), sessionLimit + 1);
        QCOMPARE(longest, 1);
    }

    void simultaneousOpenAndCloseKeepOneSessionUntilBothFinSequencesAreAcknowledged() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packets(receiver);
        AnomalyNodeTCP event{};
        const auto transmit = [&](bool inbound, bool syn, bool ack, bool fin, unsigned seq, unsigned ackSeq) {
            packets.tcp(80, syn, ack, inbound, false, fin, seq,
                        "10.0.0.8", "192.168.64.3", 0, ackSeq);
            return receiver.getTcpAnomalyFromQueue(&event);
        };
        QVERIFY(transmit(true, true, false, false, 100, 0));
        QVERIFY(transmit(false, true, false, false, 200, 0));
        QCOMPARE(event.states, QByteArray("11"));
        QVERIFY(transmit(true, false, true, true, 101, 201));
        QVERIFY(transmit(false, false, true, true, 201, 101));
        QVERIFY(transmit(true, false, true, false, 102, 201)); // Early ACK
        QCOMPARE(event.states, QByteArray("RR2"));
        QVERIFY(transmit(false, false, true, false, 202, 102));
        QVERIFY(transmit(true, false, true, false, 102, 202));
        QCOMPARE(event.states, QByteArray("222"));
        QVERIFY(transmit(true, false, true, false, 102, 202));
        QCOMPARE(event.states, QByteArray("2"));
    }

    void producerLossResetsBothDetectorsBeforeTheNextObservedPacket() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        receiver.setFlowPacksMaxCount(2);
        PacksReceiverPacketFixture packets(receiver);
        const char source[] = "10.0.0.8", destination[] = "192.168.64.3";
        packets.tcp(80, true, false, true, false, false, 10, source, destination, 1);
        packets.tcp(80, false, true, true, false, false, 11, source, destination, 2, 0, 1);
        AnomalyNodeTCP event{};
        QVERIFY(receiver.getTcpAnomalyFromQueue(&event));
        QVERIFY(receiver.getTcpAnomalyFromQueue(&event));
        QCOMPARE(event.states, QByteArray("2"));
        AnomalyNodeFlow flow{};
        QVERIFY(!receiver.getFlowAnomalyFromQueue(&flow));
        packets.tcp(80, false, true, true, false, false, 12, source, destination, 3, 0, 1);
        QVERIFY(receiver.getFlowAnomalyFromQueue(&flow));
        QCOMPARE(flow.flow_new_tcp_conn_count, 0);
    }

    void feedbackForAnEarlierTrainingEpochIsNotSavedOrApplied() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        QVERIFY(receiver.retrainPredictor("1", 1));
        const auto oldFeedback = readFile("http.feedback");
        QVERIFY(writeFile("http.samples", "#feedback-epoch 33f52b70-30c1-4b95-8fc6-8b2b478752f2\n121212\n"));
        QVERIFY(!receiver.retrainPredictor("0", 1));
        QCOMPARE(readFile("http.feedback"), oldFeedback);
        PacksReceiver restarted;
        QVERIFY(restarted.retrainPredictor("0", 1));
    }

    void tcpFeedbackAppendsInPlaceAndDoesNotReplayAnIncompleteLastRecord() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        QVERIFY(writeFile("http.feedback", "2 31\n2 30"));
        PacksReceiver receiver;
        const auto score = [](PacksReceiver &model) {
            PacksReceiverPacketFixture packets(model);
            packets.tcp(80, false, false);
            AnomalyNodeTCP result{};
            return model.getTcpAnomalyFromQueue(&result) ? result.anomaly : 0.;
        };
        QCOMPARE(score(receiver), 100.);
        QFile openBeforeAppend("http.feedback");
        QVERIFY(openBeforeAppend.open(QIODevice::ReadOnly));
        QVERIFY(receiver.retrainPredictor("1", 1));
        const auto stored = readFile("http.feedback");
        QVERIFY(stored.startsWith("2 31\n- "));
        QCOMPARE(openBeforeAppend.readAll(), stored);
        PacksReceiver restarted;
        QCOMPARE(score(restarted), 100.);
    }

    void tcpTrainingCanStartWithTheServerHalfOfAHandshake() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packets(receiver);
        receiver.setIsLearnTcp(true, LEARN_HTTP);
        packets.tcp(80, true, true);
        packets.tcp(80, false, true);
        receiver.setIsLearnTcp(false, LEARN_HTTP);
        int longest = 0;
        QCOMPARE(receiver.getLearningStrings(LEARN_HTTP, &longest), (QList<QByteArray>{"32"}));
        QCOMPARE(longest, 2);
    }

    void incompleteOverBudgetTcpRecordingIsExcludedFromTheTrainingSet() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packets(receiver);
        receiver.setIsLearnTcp(true, LEARN_HTTP);
        packets.tcp(80, true, false);
        for (int i = 0; i < PacksReceiver::maximumRecordedTcpStates; ++i)
            packets.tcp(80, false, true);
        packets.tcp(80, true, false, true, false, false, 1, "10.0.0.9");
        packets.tcp(80, true, true, false, false, false, 2, "10.0.0.9");
        receiver.setIsLearnTcp(false, LEARN_HTTP);
        int longest = 0;
        QCOMPARE(receiver.getLearningStrings(LEARN_HTTP, &longest), (QList<QByteArray>{"13"}));
        QCOMPARE(longest, 2);
    }

    void flowLearningKeepsOnlyTheNumberOfSamplesThatCanBeSaved() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        receiver.setFlowPacksMaxCount(1);
        receiver.setIsLearnFlow(true);
        PacksReceiverPacketFixture packets(receiver);
        for (int i = 0; i < SampleSom::maximumTrainingRecords + 2; ++i)
            packets.udp();
        const auto samples = receiver.getFlowLearningSamplesFromQueue();
        QCOMPARE(samples.size(), SampleSom::maximumTrainingRecords);
        QCOMPARE(receiver.droppedFlowLearningSamples(), 2u);
        qDeleteAll(samples);
    }

    void aFinObservedAfterItsAcknowledgementCanStillCloseTheSession() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packets(receiver);
        const auto send = [&](bool inbound, bool fin, unsigned sequence, unsigned ack) {
            packets.tcp(80, false, true, inbound, false, fin, sequence,
                        "10.0.0.8", "192.168.64.3", 0, ack);
        };
        send(false, false, 200, 102); // Seen before the peer's FIN is delivered to ADS.
        send(true, true, 101, 200);
        send(false, true, 200, 102);
        send(true, false, 102, 201);
        send(true, false, 102, 201);
        AnomalyNodeTCP event{};
        for (int packet = 0; packet < 5; ++packet)
            QVERIFY(receiver.getTcpAnomalyFromQueue(&event));
        QCOMPARE(event.states, QByteArray("2"));
    }

    void resetCanAcknowledgeASynWithPayload() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packets(receiver);
        packets.tcp(80, true, false, true, false, false, 100, "10.0.0.8", "192.168.64.3", 0, 0, 0, 51000, 12);
        packets.tcp(80, false, true, false, true, false, 0, "10.0.0.8", "192.168.64.3", 0, 113);
        packets.tcp(80, false, true);
        AnomalyNodeTCP event{};
        for (int packet = 0; packet < 3; ++packet)
            QVERIFY(receiver.getTcpAnomalyFromQueue(&event));
        QCOMPARE(event.states, QByteArray("2"));
    }

    void udpPaddingIsAcceptedAndHairpinTrafficHasNoSingleDirectionForAutomaticRules() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        receiver.setFlowPacksMaxCount(2);
        PacksReceiverPacketFixture packets(receiver);
        packets.datagram(64, "10.0.0.8", 3, 8);
        packets.datagram(64, "10.0.0.8", 3);
        AnomalyNodeFlow result{};
        QVERIFY(receiver.getFlowAnomalyFromQueue(&result));
        QCOMPARE(result.packetCount, 2);
        QCOMPARE(result.flow_udp_count, 100.);
        QCOMPARE(result.target.direction, 0u);
    }

    void rareFirstTcpStateCanExceedTheThresholdEvenWithAWindowOfSix() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        auto settings = receiverSettings;
        settings.replace("tcp_anomaly_depth=3", "tcp_anomaly_depth=6");
        QVERIFY(writeReceiverFiles(settings));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packets(receiver);
        packets.tcp(80, false, false);
        AnomalyNodeTCP event{};
        QVERIFY(receiver.getTcpAnomalyFromQueue(&event));
        QCOMPARE(event.states.size(), 1);
        QVERIFY(event.anomaly > receiver.getTcpAnomalyLimit());
    }

    void malformedTransportHeadersDoNotCompleteAFlowWindow() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        receiver.setFlowPacksMaxCount(1);
        PacksReceiverPacketFixture packets(receiver);
        for (const auto size : {0, 7, 9})
            packets.udp("10.0.0.8", "192.168.64.3", 0, size);
        packets.ipOnly(IPPROTO_ICMP);
        AnomalyNodeFlow result{};
        QVERIFY(!receiver.getFlowAnomalyFromQueue(&result));
        packets.udp();
        QVERIFY(receiver.getFlowAnomalyFromQueue(&result));
        QCOMPARE(result.flow_udp_count, 100.);
    }

    void incompleteIpv4RecordsStayOutOfBothDetectors() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        receiver.setFlowPacksMaxCount(1);
        PacksReceiverPacketFixture packets(receiver);
        struct {
            iphdr ip{};
            tcphdr tcp{};
        } valid;
        valid.ip.version = 4;
        valid.ip.ihl = 5;
        valid.ip.protocol = IPPROTO_TCP;
        valid.ip.tot_len = htons(sizeof(valid));
        valid.tcp.doff = 5;
        valid.tcp.syn = 1;
        const auto observe = [&](const auto &packet, int captured) {
            packets.observeRecord(QByteArray(reinterpret_cast<const char *>(&packet), captured),
                                  {sizeof(valid), 1});
        };
        observe(valid, sizeof(iphdr) - 1);
        auto packet = valid;
        packet.ip.version = 6;
        observe(packet, sizeof(packet));
        packet = valid;
        packet.ip.ihl = 4;
        observe(packet, sizeof(packet));
        packet.ip.ihl = 15;
        observe(packet, sizeof(packet));
        packet = valid;
        packet.ip.tot_len = htons(sizeof(iphdr) - 1);
        observe(packet, sizeof(packet));
        observe(valid, sizeof(iphdr) + 1);
        packet = valid;
        packet.ip.tot_len = htons(sizeof(iphdr) + 1);
        observe(packet, sizeof(iphdr) + 1);
        packet.ip.protocol = IPPROTO_UDP;
        observe(packet, sizeof(iphdr) + 1);
        packet = valid;
        packet.tcp.doff = 4;
        observe(packet, sizeof(packet));
        packet.tcp.doff = 15;
        observe(packet, sizeof(packet));
        packet = valid;
        packet.ip.frag_off = htons(1);
        observe(packet, sizeof(packet));
        AnomalyNodeTCP tcp{};
        AnomalyNodeFlow flow{};
        QVERIFY(!receiver.getTcpAnomalyFromQueue(&tcp));
        QVERIFY(!receiver.getFlowAnomalyFromQueue(&flow));
        packets.udp();
        QVERIFY(receiver.getFlowAnomalyFromQueue(&flow));
        QCOMPARE(flow.packetCount, 1);
        QCOMPARE(flow.flow_udp_count, 100.);
    }

    void flowRuleRequiresAnObservedEndpointPairAndUsesActualWindowSize() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packets(receiver);
        for (int i = 0; i < 20; ++i) packets.tcp(8000+i, true, false, false);
        AnomalyNodeFlow node{};
        QVERIFY(receiver.getFlowAnomalyFromQueue(&node));
        QCOMPARE(node.target.protocol, 1u);
        QCOMPARE(node.target.source, inet_addr("192.168.64.3"));
        QCOMPARE(node.target.destination, inet_addr("10.0.0.8"));
        QCOMPARE(node.target.direction, 2u);
        for (int i = 0; i < 20; ++i) packets.udp(i % 2 ? "10.0.0.1" : "10.0.0.2");
        QVERIFY(receiver.getFlowAnomalyFromQueue(&node));
        QCOMPARE(node.target.direction, 0u);
    }

    void referenceWindowScalesCountsButPreservesPercentages() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        QVERIFY(writeFile("flow.samples", "8\n#window 20\n0 28 1 0 0 0 100 20 0\n"));
        PacksReceiver receiver;
        receiver.setFlowPacksMaxCount(40);
        receiver.setIsLearnFlow(true);
        PacksReceiverPacketFixture packets(receiver);
        for (int i = 0; i < 40; ++i) packets.udp();
        auto samples = receiver.getFlowLearningSamplesFromQueue();
        QCOMPARE(samples.size(), 1);
        QCOMPARE(samples.first()->getKoeff(5), 100.);
        QCOMPARE(samples.first()->getKoeff(6), 20.);
        qDeleteAll(samples);
    }

    void protocolLabelsIncludeKnownNumbersAndAnUnknownFallback() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        std::srand(1729);
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        for (const auto &[number, label] : protocolLabels)
            QCOMPARE(QByteArray(PacksReceiverPacketFixture::protocolLabel(receiver, number)),
                     QByteArray(label));
    }

    void learningPortSelection_data() {
        QTest::addColumn<int>("protocol");
        QTest::addColumn<unsigned>("port");
        QTest::addColumn<bool>("acceptsOther");
        QTest::newRow("http") << LEARN_HTTP << 80u << false;
        QTest::newRow("http-alternate") << LEARN_HTTP << 8080u << false;
        QTest::newRow("https") << LEARN_HTTPS << 443u << false;
        QTest::newRow("ftp-data") << LEARN_FTP << 20u << false;
        QTest::newRow("ftp-control") << LEARN_FTP << 21u << false;
        QTest::newRow("ssh") << LEARN_SSH << 22u << false;
        QTest::newRow("telnet") << LEARN_TELNET << 23u << false;
        QTest::newRow("all") << LEARN_ALL << 23u << true;
        QTest::newRow("other") << LEARN_OTHER << 50001u << true;
    }

    void learningPortSelection() {
        QFETCH(int, protocol);
        QFETCH(unsigned, port);
        QFETCH(bool, acceptsOther);
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        std::srand(1729);
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        receiver.setIsLearnTcp(true, protocol);
        QVERIFY(receiver.getIsLearnTcp());
        QVERIFY(receiver.packCanLearned(port, 51000));
        QVERIFY(receiver.packCanLearned(51000, port));
        QCOMPARE(receiver.packCanLearned(51000, 51001), acceptsOther);
        receiver.setIsLearnTcp(false, protocol);
        QVERIFY(!receiver.getIsLearnTcp());
    }

    void tcpLearningRecordsSuccessiveStatesAndResetsBetweenSessions() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        std::srand(1729);
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packet(receiver);
        receiver.setIsLearnTcp(true, LEARN_HTTP);
        packet.tcp(80, true, false);
        packet.tcp(80, true, true, false);
        packet.tcp(80, false, true);
        packet.tcp(22, true, false);

        int maxLength = 0;
        QVERIFY(receiver.getLearningStrings(LEARN_HTTP, &maxLength).isEmpty());
        receiver.setIsLearnTcp(false, LEARN_HTTP);
        QCOMPARE(receiver.getLearningStrings(LEARN_SSH, &maxLength).size(), 0);
        QCOMPARE(receiver.getLearningStrings(LEARN_HTTP, &maxLength),
                 (QList<QByteArray>{"132"}));
        QCOMPARE(maxLength, 3);
        receiver.clearLearningStrings();
        QVERIFY(receiver.getLearningStrings(LEARN_HTTP, &maxLength).isEmpty());
        receiver.setIsLearnTcp(true, LEARN_HTTP);
        packet.tcp(80, false, true);
        receiver.setIsLearnTcp(false, LEARN_HTTP);
        QVERIFY(receiver.getLearningStrings(LEARN_HTTP, &maxLength).isEmpty());
    }

    void tcpTrainingStartsAtNewCapturedSessionsAndKeepsOtherDetectorsActive() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packet(receiver);
        packet.publishUpTo(9);
        receiver.setIsLearnTcp(true, LEARN_HTTP);
        packet.tcp(80, true, false, true, false, false, 1, "10.0.0.8", "192.168.64.3", 9);
        packet.tcp(80, false, true, true, false, false, 2, "10.0.0.8", "192.168.64.3", 10);
        packet.tcp(22, true, false);
        packet.tcp(80, true, false, true, false, false, 3, "10.0.0.8", "192.168.64.3", 11);
        AnomalyNodeTCP other{};
        QVERIFY(receiver.getTcpAnomalyFromQueue(&other));
        QCOMPARE(other.predictor, 4);
        receiver.setIsLearnTcp(false, LEARN_HTTP);
        int length = 0;
        QCOMPARE(receiver.getLearningStrings(LEARN_HTTP, &length), (QList<QByteArray>{"1"}));
        QCOMPARE(length, 1);
    }

    void recordingAndDetectionChooseTheSameModelForTwoKnownPorts() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packets(receiver);
        const auto open = [&](const char *remote, unsigned localPort) {
            packets.tcp(443, true, false, true, false, false, 1, remote, "192.168.64.3", 0, 0, 0, localPort);
        };
        open("10.0.0.8", 80);
        AnomalyNodeTCP result{};
        QVERIFY(receiver.getTcpAnomalyFromQueue(&result));
        QCOMPARE(result.predictor, 1);
        receiver.setIsLearnTcp(true, LEARN_HTTP);
        open("10.0.0.9", 80);
        open("10.0.0.10", 53000);
        QVERIFY(receiver.getTcpAnomalyFromQueue(&result));
        QCOMPARE(result.predictor, 3);
        QVERIFY(!receiver.getTcpAnomalyFromQueue(&result));
        receiver.setIsLearnTcp(false, LEARN_HTTP);
        int longest = 0;
        QCOMPARE(receiver.getLearningStrings(LEARN_HTTP, &longest), QList<QByteArray>{"1"});
        QCOMPARE(longest, 1);
    }

    void tcpAnomalyQueueKeepsStateSnapshotsAndPredictorIds() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        std::srand(1729);
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packet(receiver);
        AnomalyNodeTCP node{};
        QVERIFY(!receiver.getTcpAnomalyFromQueue(&node));
        const QList<unsigned> ports{80, 21, 443, 22, 23, 12345};
        for (unsigned port : ports) {
            packet.tcp(port, true, false);
            packet.tcp(port, false, true, false);
        }
        for (unsigned port : ports) {
            for (int i = 0; i < 2; ++i) {
                QVERIFY(receiver.getTcpAnomalyFromQueue(&node));
                QCOMPARE(node.src_ip, inet_addr(i == 0 ? "10.0.0.8" : "192.168.64.3"));
                QCOMPARE(node.dest_ip, inet_addr(i == 0 ? "192.168.64.3" : "10.0.0.8"));
                QCOMPARE(node.src_port, i == 0 ? int(port) : 51000);
                QCOMPARE(node.dest_port, i == 0 ? 51000 : int(port));
                QCOMPARE(node.direction, i == 0 ? 1u : 2u);
                QVERIFY(node.anomaly >= 0. && node.anomaly <= 100.);
                QCOMPARE(node.states, i == 0 ? QByteArray("1") : QByteArray("12"));
                const int predictor = port == 80 ? 1 : port == 21 ? 2 : port == 443 ? 3 :
                                      port == 22 ? 4 : port == 23 ? 5 : 6;
                QCOMPARE(node.predictor, predictor);
            }
        }
        QVERIFY(!receiver.getTcpAnomalyFromQueue(&node));
    }

    void sameDirectionAndReversePacketsUseBothSidesOfThePortTuple() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        std::srand(1729);
        QVERIFY(writeReceiverFiles(receiverSettings));

        for (bool firstInbound : {true, false}) {
            PacksReceiver receiver;
            PacksReceiverPacketFixture packet(receiver);
            receiver.setFlowPacksMaxCount(100);
            const QList<unsigned> ports{80, 8080, 20, 21, 443, 22, 23, 10001};
            for (unsigned port : ports) {
                packet.tcp(port, true, false, firstInbound);
                packet.tcp(port, false, true, firstInbound);
                packet.tcp(port, false, true, !firstInbound);
                packet.tcp(port, false, true, !firstInbound);
                const double initial = -std::log(0.4969);
                const double conditional = -std::log(0.9937);
                const double repeated = -std::log(.0001);
                const double scores[]{initial, initial + conditional, initial + conditional + repeated,
                                      conditional + 2 * repeated};
                for (int i = 0; i < 4; ++i) {
                    AnomalyNodeTCP anomaly{};
                    QVERIFY(receiver.getTcpAnomalyFromQueue(&anomaly));
                    const bool input = i < 2 ? firstInbound : !firstInbound;
                    QCOMPARE(anomaly.src_port, input ? int(port) : 51000);
                    QCOMPARE(anomaly.dest_port, input ? 51000 : int(port));
                    QVERIFY(std::abs(anomaly.anomaly - 100 * scores[i] / (std::min(i + 1, 3) * repeated)) < 1e-10);
                    QCOMPARE(anomaly.context, i == 3 ? QByteArray("1") : QByteArray());
                }
                AnomalyNodeTCP unused{};
                QVERIFY(!receiver.getTcpAnomalyFromQueue(&unused));
            }
        }
    }

    void retrainingUpdatesOnlyTheSelectedPredictor_data() {
        QTest::addColumn<int>("predictor");
        QTest::addColumn<unsigned>("port");
        QTest::newRow("http") << 1 << 8080u;
        QTest::newRow("ftp") << 2 << 20u;
        QTest::newRow("https") << 3 << 443u;
        QTest::newRow("ssh") << 4 << 22u;
        QTest::newRow("telnet") << 5 << 23u;
        QTest::newRow("common") << 6 << 10001u;
        QTest::newRow("unknown") << 99 << 80u;
    }

    void retrainingUpdatesOnlyTheSelectedPredictor() {
        QFETCH(int, predictor);
        QFETCH(unsigned, port);
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        std::srand(1729);
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packet(receiver);
        char sequence[] = "1";
        receiver.retrainPredictor(sequence, predictor);
        packet.tcp(port, true, false);
        packet.tcp(port == 80 || port == 8080 ? 443u : 80u, true, false);
        AnomalyNodeTCP trained{}, other{};
        QVERIFY(receiver.getTcpAnomalyFromQueue(&trained));
        QVERIFY(receiver.getTcpAnomalyFromQueue(&other));


        const double scale = 100. / -std::log(.0001);
        QVERIFY(std::abs(other.anomaly + scale * std::log(0.4969)) < 1e-10);
        const double updated = (.4969 + 2. * (1. - 63. * .0001)) / 3.;
        const double expected = predictor == 99 ? other.anomaly : -scale * std::log(updated);
        QVERIFY(std::abs(trained.anomaly - expected) < 1e-10);
    }

    void malformedOrOldFeedbackDoesNotChangeTheReplayOfValidCorrections() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        const QByteArray epoch = "6a0a9ce2-7ccc-48fe-b257-89086489a7cb";
        const auto training = "#feedback-epoch " + epoch + "\n" + readFile("http.samples");
        QVERIFY(writeFile("http.samples", training));
        const auto score = [](PacksReceiver &receiver) {
            PacksReceiverPacketFixture packet(receiver);
            packet.tcp(80, true, false);
            AnomalyNodeTCP result{};
            return receiver.getTcpAnomalyFromQueue(&result)
                ? result.anomaly : std::numeric_limits<double>::quiet_NaN();
        };
        PacksReceiver baseline;
        const double baseScore = score(baseline);
        const auto valid = epoch + " 2 - 31\n";
        QVERIFY(writeFile("http.feedback", valid));
        PacksReceiver reference;
        const double expected = score(reference);
        QVERIFY(std::isfinite(expected));
        QVERIFY(expected < baseScore);

        QByteArray corrupt("- 2 - 31\n2 31\n");
        for (const char *entry : {"bad - 31", "-1 - 31", "100 - 31", "inf - 31", "2 - x",
                                  "2 - 317", "2 - ff", "2 x 31", "2 ff 31"})
            corrupt += epoch + ' ' + entry + '\n';
        QVERIFY(writeFile("http.feedback", corrupt + valid));
        PacksReceiver restored;
        QCOMPARE(score(restored), expected);
        const auto before = readFile("http.feedback");
        QVERIFY(!restored.retrainPredictor("", 1));
        QVERIFY(!restored.retrainPredictor("!", 1));
        QVERIFY(!restored.retrainPredictor("1", 1, "!"));
        QVERIFY(!restored.retrainPredictor("1", 0));
        QCOMPARE(readFile("http.feedback"), before);
    }

    void capturedIpv4AddressesReachTheDetectors_data() {
        QTest::addColumn<QByteArray>("address");
        QTest::addColumn<QByteArray>("peer");
        QTest::newRow("private") << QByteArray("10.0.0.5") << QByteArray("198.51.100.5");
        QTest::newRow("loopback") << QByteArray("127.0.0.2") << QByteArray("127.0.0.3");
        QTest::newRow("loopback-outside-127.0.0") << QByteArray("127.1.0.2") << QByteArray("127.2.0.3");
        QTest::newRow("public-address-pair") << QByteArray("203.0.113.2") << QByteArray("198.51.100.5");
    }

    void capturedIpv4AddressesReachTheDetectors() {
        QFETCH(QByteArray, address);
        QFETCH(QByteArray, peer);
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        std::srand(1729);
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packet(receiver);
        receiver.setFlowPacksMaxCount(1);
        receiver.setIsLearnFlow(true);
        receiver.setCurFlowAnomaly(14.);
        packet.udp(address.constData(), peer.constData());
        packet.tcp(80, true, false, true, false, false, 1, address.constData(), peer.constData());
        const auto samples = receiver.getFlowLearningSamplesFromQueue();
        QCOMPARE(samples.size(), 2);
        for (auto *sample : samples) {
            QCOMPARE(sample->getAnomaly(), 14.);
        }
        QCOMPARE(samples.at(0)->getKoeff(5), 100.);
        QCOMPARE(samples.at(1)->getKoeff(4), 1.);
        qDeleteAll(samples);
        AnomalyNodeTCP tcp{};
        QVERIFY(receiver.getTcpAnomalyFromQueue(&tcp));
        QCOMPARE(tcp.src_ip, inet_addr(address.constData()));
        QCOMPARE(tcp.dest_ip, inet_addr(peer.constData()));
    }

    void flowCountsPacketsInTheSameConnectionAndResetsAtWindowBoundaries() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        auto settings = receiverSettings;
        settings.replace("flow_min_count_packs_in_conn=0", "flow_min_count_packs_in_conn=2");
        QVERIFY(writeReceiverFiles(settings));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packet(receiver);
        receiver.setFlowPacksMaxCount(3);
        receiver.setIsLearnFlow(true);
        packet.tcp(80, true, false);
        packet.tcp(80, true, true, false);
        packet.tcp(80, false, true);
        auto samples = receiver.getFlowLearningSamplesFromQueue();
        QCOMPARE(samples.size(), 1);
        QCOMPARE(samples.first()->getKoeff(3), 0.);
        qDeleteAll(samples);

        packet.tcp(80, false, true);
        packet.udp();
        packet.icmpEcho();
        samples = receiver.getFlowLearningSamplesFromQueue();
        QCOMPARE(samples.size(), 1);
        QCOMPARE(samples.first()->getKoeff(3), 100.);
        qDeleteAll(samples);
    }

    void reducingWindowSizeStartsAFreshWindowWithinTheNewLimit() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packet(receiver);
        receiver.setFlowPacksMaxCount(4);
        packet.udp();
        packet.udp();
        receiver.setFlowPacksMaxCount(1);
        packet.udp();

        AnomalyNodeFlow flow{};
        QVERIFY(receiver.getFlowAnomalyFromQueue(&flow));
        QCOMPARE(flow.flow_udp_count, 100.);
        QCOMPARE(flow.flow_size_average, 28.);
        QCOMPARE(flow.flow_little_count, 1);
        QVERIFY(!receiver.getFlowAnomalyFromQueue(&flow));
        packet.udp();
        QVERIFY(receiver.getFlowAnomalyFromQueue(&flow));
        QCOMPARE(flow.flow_little_count, 1);
    }

    void changingWindowSizeWithAReferenceModelStartsAFreshWindow() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        QVERIFY(writeFile("flow.samples", "9\n#window 20\n0 28 1 0 0 0 100 20 0 1000\n"));
        PacksReceiver receiver;
        const auto parameters = receiver.trainingParameters();
        receiver.applySettings(3, 30, parameters);
        PacksReceiverPacketFixture packet(receiver);
        for (int i = 0; i < 25; ++i) {
            packet.udp("192.0.2.1");
            packet.advance(std::chrono::milliseconds(1));
        }
        receiver.applySettings(3, 20, parameters);
        AnomalyNodeFlow flow{};
        for (int i = 0; i < 20; ++i) {
            packet.udp("192.0.2.2");
            packet.advance(std::chrono::milliseconds(1));
            QCOMPARE(receiver.getFlowAnomalyFromQueue(&flow), i == 19);
        }
        QCOMPARE(flow.packetCount, 20);
        QCOMPARE(flow.flow_diff_ip_src_count, 1);
        QCOMPARE(flow.target.source, inet_addr("192.0.2.2"));
    }

    void flowMetricsCountBothLowActivityConnections() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        std::srand(1729);
        auto settings = receiverSettings;
        settings.replace("flow_min_count_packs_in_conn=0", "flow_min_count_packs_in_conn=2");
        QVERIFY(writeReceiverFiles(settings));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packet(receiver);
        receiver.setFlowPacksMaxCount(2);
        receiver.setIsLearnFlow(true);
        receiver.setCurFlowAnomaly(20.);
        packet.tcp(80, true, false);
        packet.udp();
        const auto samples = receiver.getFlowLearningSamplesFromQueue();
        QCOMPARE(samples.size(), 1);
        QCOMPARE(samples.first()->getKoeff(3), 100.);
        QCOMPARE(samples.first()->getKoeff(4), 1.);
        QCOMPARE(samples.first()->getKoeff(5), 50.);
        qDeleteAll(samples);
    }

    void flowWindowIncludesOtherIpv4ProtocolsAndValidIcmp() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        std::srand(1729);
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packet(receiver);
        receiver.setFlowPacksMaxCount(2);
        receiver.setCurFlowAnomaly(45.);
        receiver.setIsLearnFlow(true);
        packet.ipOnly(99);
        QVERIFY(receiver.getFlowLearningSamplesFromQueue().isEmpty());
        packet.udp();

        const auto samples = receiver.getFlowLearningSamplesFromQueue();
        QCOMPARE(samples.size(), 1);
        QCOMPARE(samples.first()->getAnomaly(), 45.);
        QCOMPARE(samples.first()->getDimension(), 8);
        const double expected[]{24., 1., 0., 0., 0., 50., 2., 0.};
        for (int feature = 0; feature < 8; ++feature)
            QCOMPARE(samples.first()->getKoeff(feature), expected[feature]);
        receiver.clearFlowLearningSamples();
        QVERIFY(receiver.getFlowLearningSamplesFromQueue().isEmpty());
        qDeleteAll(samples);

        AnomalyNodeFlow node{};
        QVERIFY(!receiver.getFlowAnomalyFromQueue(&node));
        receiver.setIsLearnFlow(false);
        packet.udp("10.0.0.9");
        packet.icmpEcho();
        QVERIFY(receiver.getFlowAnomalyFromQueue(&node));
        QVERIFY(node.winner >= 0 && node.winner < 225);
        QCOMPARE(node.flow_size_average, 56.);
        QCOMPARE(node.flow_diff_ip_src_count, 2);
        QCOMPARE(node.flow_icmp_count, 50.);
        QCOMPARE(node.flow_low_active_conn_count, 0.);
        QCOMPARE(node.flow_new_tcp_conn_count, 0);
        QCOMPARE(node.flow_udp_count, 50.);
        QCOMPARE(node.flow_little_count, 1);
        QCOMPARE(node.flow_big_count, 0);
        QVERIFY(node.anomaly >= receiver.getSOM()->getNeuron(node.winner / 15, node.winner % 15)->getAnomaly());
        QVERIFY(node.anomaly <= 100.);
        QVERIFY(!receiver.getFlowAnomalyFromQueue(&node));
    }

    void flowRateDistinguishesTheSameTrafficAtTwoArrivalRates() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        QVERIFY(writeFile("flow.samples", "9\n#window 20\n0 84 1 100 0 0 0 0 0 10\n"
                                              "85 84 1 100 0 0 0 0 0 1000\n"));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packet(receiver);
        AnomalyNodeFlow slow{}, fast{};
        for (auto interval : {std::chrono::milliseconds(100), std::chrono::milliseconds(1)}) {
            for (int i = 0; i < receiver.getFlowPacksMaxCount(); ++i) {
                packet.icmpEcho();
                packet.advance(interval);
            }
            auto &result = interval.count() == 100 ? slow : fast;
            QVERIFY(receiver.getFlowAnomalyFromQueue(&result));
        }
        QCOMPARE(slow.flow_size_average, fast.flow_size_average);
        QCOMPARE(slow.flow_icmp_count, fast.flow_icmp_count);
        QVERIFY(slow.anomaly < receiver.getFlowAnomalyLimit());
        QVERIFY(fast.anomaly >= receiver.getFlowAnomalyLimit());
        QVERIFY(std::abs(slow.packetsPerSecond - 10.) < 1e-9);
        QVERIFY(std::abs(fast.packetsPerSecond - 1000.) < 1e-9);
    }

    void sparseBurstUsesTheWholeTimeWindowForTheRate() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        QVERIFY(writeFile("flow.samples", "9\n#window 20\n0 84 1 100 0 0 0 0 0 1\n"
                                              "85 84 1 100 0 0 0 0 0 1000\n"));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packet(receiver);
        packet.icmpEcho();
        packet.advance(std::chrono::milliseconds(1));
        packet.icmpEcho();
        packet.advance(std::chrono::seconds(2));
        packet.icmpEcho();
        AnomalyNodeFlow result{};
        QVERIFY(receiver.getFlowAnomalyFromQueue(&result));
        QCOMPARE(result.packetCount, 2);
        QCOMPARE(result.packetsPerSecond, 1.);
        QVERIFY(result.anomaly < receiver.getFlowAnomalyLimit());
    }

    void flowWindowReachesATimeBoundaryEvenBeforeThePacketLimit() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packet(receiver);
        packet.udp();
        packet.advance(std::chrono::seconds(3));
        packet.icmpEcho();
        AnomalyNodeFlow result{};
        QVERIFY(receiver.getFlowAnomalyFromQueue(&result));
        QCOMPARE(result.packetCount, 1);
        QCOMPARE(result.flow_udp_count, 100.);
        QCOMPARE(result.packetsPerSecond, .5);
    }

    void legacySomUsesTheSameMetricsAfterLiveWindowChangeAndRestart() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        QVERIFY(writeFile("flow.samples", "8\n0 28 1 0 0 0 100 20 0\n75 60 10 0 90 2 100 20 0\n"));
        PacksReceiver live;
        live.applySettings(3, 40, live.trainingParameters());
        auto settings = receiverSettings;
        settings.replace("flow_packs_max_count=20", "flow_packs_max_count=40");
        QVERIFY(writeFile("ads.settings", settings));
        PacksReceiver restarted;
        AnomalyNodeFlow expected{}, actual{};
        for (auto *receiver : {&live, &restarted}) {
            PacksReceiverPacketFixture packets(*receiver);
            for (int i = 0; i < 40; ++i)
                packets.datagram(90, "10.0.0.9");
            auto &result = receiver == &live ? actual : expected;
            QVERIFY(receiver->getFlowAnomalyFromQueue(&result));
        }
        QCOMPARE(actual.winner, expected.winner);
        QVERIFY(std::abs(actual.anomaly - expected.anomaly) < 1e-12);
    }

    void rebuildingSomDiscardsQueuedScoresFromThePreviousModel() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        receiver.setFlowPacksMaxCount(2);
        PacksReceiverPacketFixture packets(receiver);
        const auto oldVersion = receiver.currentFlowModelVersion();
        const auto sendWindow = [&] {
            packets.udp();
            packets.udp();
        };
        sendWindow();
        AnomalyNodeFlow result{};
        QVERIFY(receiver.getFlowAnomalyFromQueue(&result));
        QCOMPARE(result.modelVersion, oldVersion);
        sendWindow();

        QVERIFY(writeFile("flow.samples", "8\n#window 2\n0 28 1 0 0 0 100 2 0\n"));
        receiver.reloadFlowModel();
        QVERIFY(receiver.flowModelError().isEmpty());
        QVERIFY(receiver.currentFlowModelVersion() != oldVersion);
        QVERIFY(!receiver.getFlowAnomalyFromQueue(&result));

        sendWindow();
        QVERIFY(receiver.getFlowAnomalyFromQueue(&result));
        QCOMPARE(result.modelVersion, receiver.currentFlowModelVersion());
        QCOMPARE(result.anomaly, 0.);
    }

    void failedSomReloadKeepsTheLastTrainedModelAndQueuedScores() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        QVERIFY(writeFile("flow.samples", "8\n#window 20\n42 28 1 0 0 0 100 20 0\n"));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packets(receiver);
        const auto version = receiver.currentFlowModelVersion();
        const auto sendWindow = [&] {
            for (int i = 0; i < receiver.getFlowPacksMaxCount(); ++i)
                packets.udp();
        };
        sendWindow();
        const auto model = receiver.flowModel();
        QVERIFY(writeFile("flow.samples", "truncated"));
        receiver.reloadFlowModel();
        QVERIFY(!receiver.flowModelError().isEmpty());
        QCOMPARE(receiver.currentFlowModelVersion(), version);
        QVERIFY(receiver.flowModel() == model);
        sendWindow();
        for (int i = 0; i < 2; ++i) {
            AnomalyNodeFlow result{};
            QVERIFY(receiver.getFlowAnomalyFromQueue(&result));
            QCOMPARE(result.anomaly, 42.);
            QCOMPARE(result.modelVersion, version);
        }
    }

    void changingWindowSizeDoesNotFractionalizeTheOnlySource() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        auto settings = receiverSettings;
        settings.replace("flow_packs_max_count=20", "flow_packs_max_count=40");
        QVERIFY(writeReceiverFiles(settings));
        QVERIFY(writeFile("flow.samples", "8\n#window 20\n0 28 1 0 0 0 100 20 0\n"));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packet(receiver);
        receiver.setIsLearnFlow(true);
        for (int i = 0; i < 40; ++i)
            packet.udp();
        const auto samples = receiver.getFlowLearningSamplesFromQueue();
        QCOMPARE(samples.size(), 1);
        QCOMPARE(samples.first()->getKoeff(1), 1.);
        QCOMPARE(samples.first()->getKoeff(6), 20.);
        qDeleteAll(samples);
    }
};

QTEST_MAIN(ReceiverTest)
#include "test_receiver.moc"
