#include "receiver_packet_fixture.h"
#include "receiver_files.h"
#include "protocol_labels.h"

#include <QtTest>
#include <cmath>

class ReceiverTest : public QObject {
    Q_OBJECT

private slots:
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
        packets.tcp(80, true, false);
        packets.tcp(80, false, false, true, true);
        packets.tcp(80, true, false);
        packets.advance(std::chrono::minutes(6));
        packets.tcp(80, false, true);
        receiver.setIsLearnTcp(false, LEARN_HTTP);
        int length = 0;
        QCOMPARE(receiver.getLearningStrings(LEARN_HTTP, &length),
                 (QList<QByteArray>{"18", "1", "2"}));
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
        QCOMPARE(receiver.getLearningStrings(LEARN_HTTP, &maxLength),
                 (QList<QByteArray>{"2"}));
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
                const double initial = -std::log(0.4873);
                const double conditional = -std::log(0.9745);
                const double repeated = -std::log(.0001);
                const double scores[]{initial, initial + conditional, initial + conditional + repeated,
                                      initial + 2 * repeated};
                for (int i = 0; i < 4; ++i) {
                    AnomalyNodeTCP anomaly{};
                    QVERIFY(receiver.getTcpAnomalyFromQueue(&anomaly));
                    const bool input = i < 2 ? firstInbound : !firstInbound;
                    QCOMPARE(anomaly.src_port, input ? int(port) : 51000);
                    QCOMPARE(anomaly.dest_port, input ? 51000 : int(port));
                    QVERIFY(std::abs(anomaly.anomaly - 100 * scores[i] / (3 * repeated)) < 1e-10);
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


        const double scale = 100. / (-3. * std::log(.0001));
        QVERIFY(std::abs(other.anomaly + scale * std::log(0.4873)) < 1e-10);
        const double updated = (.4873 + 2. * (1. - 255. * .0001)) / 3.;
        const double expected = predictor == 99 ? other.anomaly : -scale * std::log(updated);
        QVERIFY(std::abs(trained.anomaly - expected) < 1e-10);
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
        packet.ipOnly(IPPROTO_ICMP);
        samples = receiver.getFlowLearningSamplesFromQueue();
        QCOMPARE(samples.size(), 1);
        QCOMPARE(samples.first()->getKoeff(3), 100.);
        qDeleteAll(samples);
    }

    void reducingWindowSizeCompletesTheCurrentWindowUsingItsActualPacketCount() {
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
        QCOMPARE(flow.flow_little_count, 3);
        QVERIFY(!receiver.getFlowAnomalyFromQueue(&flow));
        packet.udp();
        QVERIFY(receiver.getFlowAnomalyFromQueue(&flow));
        QCOMPARE(flow.flow_little_count, 1);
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

    void flowLearningRecordsMetricsOnlyAfterConfiguredPacketCount() {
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
        packet.udp();
        QVERIFY(receiver.getFlowLearningSamplesFromQueue().isEmpty());
        packet.ipOnly(IPPROTO_ICMP);

        const auto samples = receiver.getFlowLearningSamplesFromQueue();
        QCOMPARE(samples.size(), 1);
        QCOMPARE(samples.first()->getAnomaly(), 45.);
        QCOMPARE(samples.first()->getDimension(), 8);
        const double expected[]{24., 1., 50., 0., 0., 50., 2., 0.};
        for (int feature = 0; feature < 8; ++feature)
            QCOMPARE(samples.first()->getKoeff(feature), expected[feature]);
        receiver.clearFlowLearningSamples();
        QVERIFY(receiver.getFlowLearningSamplesFromQueue().isEmpty());
        qDeleteAll(samples);

        AnomalyNodeFlow node{};
        QVERIFY(!receiver.getFlowAnomalyFromQueue(&node));
        receiver.setIsLearnFlow(false);
        packet.udp("10.0.0.9");
        packet.ipOnly(IPPROTO_ICMP);
        QVERIFY(receiver.getFlowAnomalyFromQueue(&node));
        QVERIFY(node.winner >= 0 && node.winner < 225);
        QCOMPARE(node.flow_size_average, 24.);
        QCOMPARE(node.flow_diff_ip_src_count, 2);
        QCOMPARE(node.flow_icmp_count, 50.);
        QCOMPARE(node.flow_low_active_conn_count, 0.);
        QCOMPARE(node.flow_new_tcp_conn_count, 0);
        QCOMPARE(node.flow_udp_count, 50.);
        QCOMPARE(node.flow_little_count, 2);
        QCOMPARE(node.flow_big_count, 0);
        QVERIFY(node.anomaly >= receiver.getSOM()->getNeuron(node.winner / 15, node.winner % 15)->getAnomaly());
        QVERIFY(node.anomaly <= 100.);
        QVERIFY(!receiver.getFlowAnomalyFromQueue(&node));
    }
};

QTEST_MAIN(ReceiverTest)
#include "test_receiver.moc"
