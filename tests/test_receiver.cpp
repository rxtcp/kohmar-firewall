#include "receiver_packet_fixture.h"
#include "receiver_files.h"
#include "protocol_labels.h"

#include <QtTest>
#include <cmath>

class ReceiverTest : public QObject {
    Q_OBJECT

private slots:
    void settingsAcceptConfiguredValuesAndPreserveExistingRangeBehavior() {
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
        QCOMPARE(receiver.getFlowPacksMaxCount(), 4);
        QCOMPARE(receiver.getFlowMinCountPacksInConn(), -2);
        QCOMPARE(receiver.getFlowAnomalyLimit(), 120);
        QVERIFY(receiver.getFlowGenerateRules());
        QVERIFY(!receiver.getIsLearnTcp());
        QVERIFY(!receiver.getIsLearnFlow());
        QVERIFY(receiver.getSOM());
        QVERIFY(!readFile("http.dot").isEmpty());

        receiver.start();
        receiver.wait(); // Missing readerd.conf returns before the device is opened.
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

    void tcpLearningFiltersPortsAndRetainsTheRecordedSampleAfterRead() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        std::srand(1729);
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packet(receiver);
        receiver.setIsLearnTcp(true, LEARN_HTTP);
        packet.tcp(80, true, false);
        packet.tcp(22, true, false);
        int maxLength = 0;
        QVERIFY(receiver.getLerningStrings(LEARN_HTTP, &maxLength).isEmpty());
        receiver.setIsLearnTcp(false, LEARN_HTTP);
        const auto sequences = receiver.getLerningStrings(LEARN_SSH, &maxLength);
        QCOMPARE(sequences.size(), 1);
        QCOMPARE(QByteArray(sequences.first()), QByteArray("1"));
        QCOMPARE(maxLength, 1);
        receiver.clearLearningStrings();
        QCOMPARE(receiver.getLerningStrings(LEARN_HTTP, &maxLength).size(), 1);
    }

    void tcpAnomalyQueueKeepsOrderAndExposesAnEmptyStateString() {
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
                QCOMPARE(node.src_ip, inet_addr("10.0.0.8"));
                QCOMPARE(node.dest_ip, inet_addr("192.168.64.3"));
                QCOMPARE(node.src_port, int(port));
                QCOMPARE(node.dest_port, 51000);
                QVERIFY(node.anomaly >= 0. && node.anomaly <= 100.);
                QCOMPARE(QByteArray(node.states), QByteArray(""));
                delete[] node.states;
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
                packet.tcp(port, true, false, !firstInbound);
                packet.tcp(port, false, true, !firstInbound);
                const double initial = -std::log(0.4873);
                const double conditional = -std::log(0.9745);
                const double scores[]{initial, initial + conditional,
                                      initial + 2 * conditional, initial + 2 * conditional};
                for (double score : scores) {
                    AnomalyNodeTCP anomaly{};
                    QVERIFY(receiver.getTcpAnomalyFromQueue(&anomaly));
                    delete[] anomaly.states;
                    QCOMPARE(anomaly.src_port, firstInbound ? int(port) : 51000);
                    QCOMPARE(anomaly.dest_port, firstInbound ? 51000 : int(port));
                    QVERIFY(std::abs(anomaly.anomaly - score) < 1e-10);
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
        delete[] trained.states;
        delete[] other.states;
        QVERIFY(std::abs(other.anomaly + std::log(0.4873)) < 1e-10);
        const double expected = predictor == 99 ? other.anomaly : -std::log(0.4873 * 3);
        QVERIFY(std::abs(trained.anomaly - expected) < 1e-10);
    }

    void lanFilterRecognizesPrivateAndLoopbackAddressesInEitherEndpoint_data() {
        QTest::addColumn<QByteArray>("address");
        QTest::addColumn<bool>("accepted");
        QTest::newRow("ten") << QByteArray("10.0.0.5") << true;
        QTest::newRow("loopback") << QByteArray("127.0.0.2") << true;
        QTest::newRow("other-127") << QByteArray("127.0.1.2") << false;
        QTest::newRow("nonzero-loopback-second-octet") << QByteArray("127.1.0.2") << false;
        QTest::newRow("172-below") << QByteArray("172.15.0.1") << false;
        QTest::newRow("172-first") << QByteArray("172.16.0.1") << true;
        QTest::newRow("172-last") << QByteArray("172.31.0.1") << true;
        QTest::newRow("172-above") << QByteArray("172.32.0.1") << false;
        QTest::newRow("192-local") << QByteArray("192.168.0.1") << true;
        QTest::newRow("192-other") << QByteArray("192.169.0.1") << false;
        QTest::newRow("public") << QByteArray("203.0.113.2") << false;
    }

    void lanFilterRecognizesPrivateAndLoopbackAddressesInEitherEndpoint() {
        QFETCH(QByteArray, address);
        QFETCH(bool, accepted);
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        std::srand(1729);
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacksReceiver receiver;
        PacksReceiverPacketFixture packet(receiver);
        receiver.setFlowPacksMaxCount(1);
        receiver.setIsLearnFlow(true);
        receiver.setCurFlowAnomaly(14.);
        packet.udp(address.constData(), "198.51.100.5");
        packet.udp("198.51.100.5", address.constData());
        const auto samples = receiver.getFlowLearningSamplesFromQueue();
        QCOMPARE(samples.size(), accepted ? 2 : 0);
        for (auto *sample : samples) {
            QCOMPARE(sample->getAnomaly(), 14.);
            QCOMPARE(sample->getKoeff(5), 100.);
        }
        qDeleteAll(samples);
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
        packet.ipOnly(IPPROTO_ICMP, "198.51.100.7", "203.0.113.3");
        packet.ipOnly(99);
        packet.udp();
        QVERIFY(receiver.getFlowLearningSamplesFromQueue().isEmpty());
        packet.ipOnly(IPPROTO_ICMP);

        const auto samples = receiver.getFlowLearningSamplesFromQueue();
        QCOMPARE(samples.size(), 1);
        QCOMPARE(samples.first()->getAnomaly(), 45.);
        QCOMPARE(samples.first()->getDimension(), 8);
        const double expected[]{24., 2., 50., 0., 0., 50., 2., 0.};
        for (int feature = 0; feature < 8; ++feature)
            QCOMPARE(samples.first()->getKoeff(feature), expected[feature]);
        receiver.clearFlowLearningSamples();
        QVERIFY(receiver.getFlowLearningSamplesFromQueue().isEmpty());
        qDeleteAll(samples);

        AnomalyNodeFlow node{};
        QVERIFY(!receiver.getFlowAnomalyFromQueue(&node));
        receiver.setIsLearnFlow(false);
        packet.udp();
        packet.ipOnly(IPPROTO_ICMP);
        QVERIFY(receiver.getFlowAnomalyFromQueue(&node));
        QVERIFY(node.winner >= 0 && node.winner < 225);
        QCOMPARE(node.anomaly, receiver.getSOM()->getNeuron(node.winner / 15, node.winner % 15)->getAnomaly());
        QVERIFY(!receiver.getFlowAnomalyFromQueue(&node));
    }
};

QTEST_MAIN(ReceiverTest)
#include "test_receiver.moc"
