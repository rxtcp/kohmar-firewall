#include "receiver_packet_fixture.h"
#include "receiver_files.h"
#include "protocol_labels.h"

#include <QHostAddress>
#include <QtTest>
#include <array>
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
        QVERIFY(receiver.flowModel());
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

    void fixedPacketStreamKeepsScoreOrderAcrossSomReplacement() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        QVERIFY(writeFile("flow.samples", "9\n#window 20\n0 28 1 0 0 0 100 20 0 10\n"
                                          "85 84 1 100 0 0 0 0 0 1000\n"));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packets(receiver);
        const auto initialVersion = receiver.currentFlowModelVersion();
        const auto sendUdp = [&](int count) {
            for (int i = 0; i < count; ++i) {
                packets.udp();
                packets.advance(std::chrono::milliseconds(100));
            }
        };

        // Scores from deea2ea. Allow rounding differences in log and exp across libm builds.
        constexpr double tolerance = 1e-10;
        const auto checkTcp = [&](bool inbound, const char *context, const char *states, double score) {
            AnomalyNodeTCP result{};
            QVERIFY(receiver.getTcpAnomalyFromQueue(&result));
            QCOMPARE(result.src_port, inbound ? 80 : 51000);
            QCOMPARE(result.dest_port, inbound ? 51000 : 80);
            QCOMPARE(result.context, QByteArray(context));
            QCOMPARE(result.states, QByteArray(states));
            QCOMPARE(result.predictor, 1);
            QVERIFY(std::abs(result.anomaly - score) < tolerance);
        };
        const auto checkFlow = [&](FlowModelVersion version, int winner, double rate, double score) {
            AnomalyNodeFlow result{};
            QVERIFY(receiver.getFlowAnomalyFromQueue(&result));
            QCOMPARE(result.packetCount, 20);
            QCOMPARE(result.modelVersion, version);
            QCOMPARE(result.winner, winner);
            QVERIFY(std::abs(result.packetsPerSecond - rate) < tolerance);
            QVERIFY(std::abs(result.anomaly - score) < tolerance);
        };
        const auto checkQueuesEmpty = [&] {
            AnomalyNodeTCP tcp{};
            AnomalyNodeFlow flow{};
            QVERIFY(!receiver.getTcpAnomalyFromQueue(&tcp));
            QVERIFY(!receiver.getFlowAnomalyFromQueue(&flow));
        };

        packets.tcp(80, true, false);
        for (int i = 0; i < 10; ++i)
            packets.tcp(80, false, true, i % 2 == 0);
        sendUdp(49);

        checkTcp(true, "", "1", 7.5932750813616812);
        checkTcp(true, "", "12", 3.8309464179295505);
        checkTcp(false, "", "122", 35.887297611953038);
        checkTcp(true, "1", "222", 66.689539251499141);
        constexpr std::array contexts{"12", "122", "1222", "12222", "122222", "222222", "222222"};
        bool inbound = false;
        for (const auto *context : contexts) {
            checkTcp(inbound, context, "222", 100.);
            inbound = !inbound;
        }
        checkFlow(initialVersion, 11, 23.75, 10.471716730443049);
        checkFlow(initialVersion, 25, 10., 0.);
        checkFlow(initialVersion, 25, 10., 0.);
        checkQueuesEmpty();

        QVERIFY(writeFile("flow.samples", "9\n#window 20\n42 28 1 0 0 0 100 20 0 10\n"));
        receiver.reloadFlowModel();
        const auto updatedVersion = receiver.currentFlowModelVersion();
        QVERIFY(updatedVersion != initialVersion);
        packets.advance(std::chrono::minutes(6));
        packets.tcp(80, true, false);
        sendUdp(19);

        checkTcp(true, "", "1", 7.5932750813616812);
        checkFlow(updatedVersion, 40, 10.555555555555555, 40.13131250622174);
        checkQueuesEmpty();
        QCOMPARE(receiver.droppedCaptureCount(), quint64(0));
        QCOMPARE(receiver.droppedAnomalyCount(), quint64(0));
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
        QVERIFY(node.anomaly >=
                receiver.flowModel()->getNeuron(node.winner / 15, node.winner % 15)->getAnomaly());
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
