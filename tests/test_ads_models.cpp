#include "Capture/packet_receiver.h"
#include "Runtime/compose_adapters.h"
#include "SOM/som_sample_file.h"
#include "receiver_files.h"
#include "receiver_packet_fixture.h"

#include <QtTest>
#include <cmath>
#include <cstdlib>

class AdsModelsTest : public QObject {
    Q_OBJECT

  private slots:
    void shippedTcpModelDistinguishesCommonStatesAndRaisesAnAlertAtItsDefaultThreshold() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QDir shipped(QStringLiteral(KOHMAR_SOURCE_DIR "/ADS/assets"));
        for (const auto &file : shipped.entryList({"*.samples", "ads.settings"}, QDir::Files))
            QVERIFY(QFile::copy(shipped.filePath(file), file));
        PacketReceiver receiver;
        PacketReceiverFixture packets(receiver);
        const auto runtime = bindAdsApplication(receiver, nullptr);
        auto &application = *runtime;
        packets.tcp(80, false, true);
        application.pollTcp();
        QVERIFY(application.alertHistory(DetectorId::Pst).empty());
        // No TCP flags is an unobserved state in the shipped SSH sample.
        for (int i = 0; i < receiver.getTcpDepth(); ++i)
            packets.tcp(22, false, false);
        application.pollTcp();
        QVERIFY(!application.alertHistory(DetectorId::Pst).empty());
    }

    void shippedSshModelAcceptsAnOrdinaryBidirectionalHandshake() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        const QDir shipped(QStringLiteral(KOHMAR_SOURCE_DIR "/ADS/assets"));
        for (const auto &name : shipped.entryList({"*.samples", "ads.settings"}, QDir::Files))
            QVERIFY(QFile::copy(shipped.filePath(name), name));
        PacketReceiver receiver;
        PacketReceiverFixture packets(receiver);
        packets.tcp(22, true, false, false, false, false, 100);
        packets.tcp(22, true, true, true, false, false, 500, "10.0.0.8", "192.168.64.3", 0, 101);
        packets.tcp(22, false, true, false, false, false, 101, "10.0.0.8", "192.168.64.3", 0, 501);
        TcpObservation result{};
        for (const QByteArray &states : {QByteArray("1"), QByteArray("13"), QByteArray("132")}) {
            QVERIFY(assignObservation(receiver.takeTcpObservation(), result));
            QCOMPARE(result.states, states);
            QVERIFY2(result.anomaly < receiver.getTcpAnomalyLimit(),
                     qPrintable(QString::number(result.anomaly)));
        }
    }

    void shippedFlowSamplesDescribeReproducibleDefaultWindows() {
        QDir shipped(QStringLiteral(KOHMAR_SOURCE_DIR "/ADS/assets"));
        auto reference = loadSomSamples(shipped.filePath("flow.samples"));
        QCOMPARE(reference.size(), 8);
        for (int profile = 0; profile < reference.size(); ++profile) {
            TemporaryWorkingDirectory directory;
            QVERIFY(directory.enter());
            QVERIFY(writeReceiverFiles(readFile(shipped.filePath("ads.settings"))));
            QVERIFY(writeFile("flow.samples", readFile(shipped.filePath("flow.samples"))));
            PacketReceiver receiver;
            PacketReceiverFixture packet(receiver);
            receiver.setIsLearnFlow(true);
            const int count = profile == 7 ? 1 : receiver.flowWindowPacketLimit();
            for (int i = 0; i < count; ++i) {
                switch (profile) {
                case 0:
                    packet.tcp(80, i == 0, i != 0);
                    break;
                case 1:
                    packet.datagram(512);
                    break;
                case 2:
                    if (i % 2)
                        packet.datagram(512);
                    else
                        packet.tcp(80, i == 0, i != 0);
                    break;
                case 3:
                case 4:
                    packet.icmpEcho();
                    break;
                case 5:
                    packet.tcp(8000 + i, true, false);
                    break;
                case 6:
                    packet.datagram(52, ("10.0.0." + std::to_string(i + 1)).c_str());
                    break;
                case 7:
                    packet.datagram(512);
                    break;
                }
                packet.advance(std::chrono::milliseconds(profile == 3 ? 100 : 1));
            }
            if (profile == 7) {
                packet.advance(std::chrono::seconds(2));
                packet.datagram(512);
            }
            auto samples = receiver.getFlowLearningSamplesFromQueue();
            QCOMPARE(samples.size(), 1);
            QCOMPARE(samples.first().getDimension(), 9);
            for (int j = 0; j < 9; ++j)
                QVERIFY(std::abs(samples.first().coefficient(j) - reference[profile].coefficient(j)) < 1e-9);
        }
    }

    void shippedSomAcceptsATypicalIsolatedUdpDatagram() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        const QDir shipped(QStringLiteral(KOHMAR_SOURCE_DIR "/ADS/assets"));
        QVERIFY(writeReceiverFiles(readFile(shipped.filePath("ads.settings"))));
        QVERIFY(writeFile("flow.samples", readFile(shipped.filePath("flow.samples"))));
        PacketReceiver receiver;
        PacketReceiverFixture packets(receiver);
        packets.datagram(640);
        packets.advance(std::chrono::seconds(3));
        packets.datagram(640);
        FlowObservation result{};
        QVERIFY(assignObservation(receiver.takeFlowObservation(), result));
        QCOMPARE(result.packetsPerSecond, .5);
        QVERIFY(result.anomaly < receiver.getFlowAnomalyLimit());
    }

    void shippedSomScoresNormalAndAnomalousExamplesOnOppositeSidesOfTheThreshold() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        std::srand(1729);
        QDir shipped(QStringLiteral(KOHMAR_SOURCE_DIR "/ADS/assets"));
        QVERIFY(writeReceiverFiles(readFile(shipped.filePath("ads.settings"))));
        QVERIFY(writeFile("flow.samples", readFile(shipped.filePath("flow.samples"))));
        PacketReceiver receiver;
        auto samples = loadSomSamples("flow.samples");
        const auto map = receiver.flowModel();
        for (const auto &s : samples) {
            const auto match = map->recognize(s);
            QVERIFY(match);
            const int winner = match->index;
            const auto estimated = map->cell(winner / map->getM(), winner % map->getM())->getAnomaly();
            QCOMPARE(estimated >= receiver.getFlowAnomalyLimit(),
                     s.getAnomaly() >= receiver.getFlowAnomalyLimit());
        }
    }

    void shippedSomSeparatesHeldOutNormalAndLargeUdpWindows() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        std::srand(1729);
        const QDir shipped(QStringLiteral(KOHMAR_SOURCE_DIR "/ADS/assets"));
        QVERIFY(writeReceiverFiles(readFile(shipped.filePath("ads.settings"))));
        QVERIFY(writeFile("flow.samples", readFile(shipped.filePath("flow.samples"))));
        PacketReceiver receiver;
        PacketReceiverFixture packets(receiver);
        int falseAlarms = 0, missed = 0;
        double previousScore = 0.;
        for (const int wireLength : {640, 900, 1500, 3500, 4000, 5500}) {
            for (int i = 0; i < receiver.flowWindowPacketLimit(); ++i) {
                packets.datagram(wireLength);
                packets.advance(std::chrono::milliseconds(1));
            }
            FlowObservation result{};
            QVERIFY(assignObservation(receiver.takeFlowObservation(), result));
            QCOMPARE(result.flow_size_average, double(wireLength));
            const bool anomalous = wireLength > 2000;
            const bool alarm = result.anomaly >= receiver.getFlowAnomalyLimit();
            falseAlarms += alarm && !anomalous;
            missed += anomalous && !alarm;
            QVERIFY(result.anomaly >= previousScore && result.anomaly <= 100.);
            previousScore = result.anomaly;
        }
        QCOMPARE(falseAlarms, 0);
        QCOMPARE(missed, 0);
    }

    void retransmittedHttpsHandshakeSegmentsDoNotAddPstStates() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QDir shipped(QStringLiteral(KOHMAR_SOURCE_DIR "/ADS/assets"));
        for (const auto &file : shipped.entryList({"*.samples", "ads.settings"}, QDir::Files))
            QVERIFY(QFile::copy(shipped.filePath(file), file));
        PacketReceiver receiver;
        PacketReceiverFixture packets(receiver);
        for (int i = 0; i < 3; ++i)
            packets.tcp(443, true, false, true, false, false, 100);
        TcpObservation event{};
        QVERIFY(assignObservation(receiver.takeTcpObservation(), event));
        QCOMPARE(event.states, QByteArray("1"));
        QVERIFY(event.anomaly < receiver.getTcpAnomalyLimit());
        QVERIFY(!assignObservation(receiver.takeTcpObservation(), event));
        for (int i = 0; i < 2; ++i)
            packets.tcp(443, true, true, false, false, false, 200);
        QVERIFY(assignObservation(receiver.takeTcpObservation(), event));
        QCOMPARE(event.states, QByteArray("13"));
        QVERIFY(!assignObservation(receiver.takeTcpObservation(), event));
        packets.tcp(443, false, true);
        QVERIFY(assignObservation(receiver.takeTcpObservation(), event));
        QCOMPARE(event.states, QByteArray("132"));
        packets.tcp(443, true, false, true, false, false, 101);
        QVERIFY(assignObservation(receiver.takeTcpObservation(), event));
        QCOMPARE(event.states, QByteArray("1"));
    }
};

QTEST_GUILESS_MAIN(AdsModelsTest)
#include "test_ads_models.moc"
