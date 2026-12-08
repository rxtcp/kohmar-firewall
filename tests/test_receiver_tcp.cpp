#include "receiver_packet_fixture.h"
#include "receiver_files.h"

#include <QHostAddress>
#include <QtTest>
#include <QLockFile>
#include <array>
#include <cmath>
#include <limits>

class ReceiverTcpTest : public QObject {
    Q_OBJECT

private slots:
  void unreadRingFramesDoNotResetTcpHistoryBetweenFlowWindows() {
      TemporaryWorkingDirectory directory;
      QVERIFY(directory.enter());
      QVERIFY(writeReceiverFiles(receiverSettings));
      PacketReceiver receiver;
      receiver.setFlowWindowPacketLimit(1);
      PacketReceiverFixture packets(receiver);
      packets.tcp(80, true, false, true, false, false, 1, "10.0.0.8", "192.168.64.3", 1);
      TcpObservation score{};
      QVERIFY(assignObservation(receiver.takeTcpObservation(), score));
      QCOMPARE(score.states, QByteArray("1"));

      packets.publishUpTo(2);
      packets.pollAtIdleDeadline();
      packets.tcp(80, false, true, true, false, false, 2, "10.0.0.8", "192.168.64.3", 2);
      QVERIFY(assignObservation(receiver.takeTcpObservation(), score));
      QCOMPARE(score.states, QByteArray("12"));
  }

    void tcpResetAndIdleExpiryStartFreshSequencesAndKeepTrainingData() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacketReceiver receiver;
        PacketReceiverFixture packets(receiver);
        receiver.setIsLearnTcp(true, detection::LearnProtocol::Http);
        packets.tcp(80, true, false, true, false, false, 100);
        packets.tcp(80, false, true, false, true, false, 0,
                    "10.0.0.8", "192.168.64.3", 0, 101);
        packets.tcp(80, true, false, true, false, false, 100);
        packets.advance(std::chrono::minutes(6));
        packets.tcp(80, false, true);
        receiver.setIsLearnTcp(false, detection::LearnProtocol::Http);
        int length = 0;
        QCOMPARE(receiver.getLearningStrings(detection::LearnProtocol::Http, &length),
                 (QList<QByteArray>{"1:", "1"}));
    }

    void tcpSessionCapacityRecoversAfterIdleSessionsExpire() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacketReceiver receiver;
        receiver.setFlowWindowPacketLimit(300);
        receiver.setIsLearnTcp(true, detection::LearnProtocol::Http);
        PacketReceiverFixture packets(receiver);
        constexpr int sessionLimit = 100000;
        for (int i = 0; i <= sessionLimit; ++i) {
            const auto source = QHostAddress(0x0a000000u + i).toString().toLatin1();
            packets.tcp(80, true, false, true, false, false, 1, source.constData());
        }
        receiver.setFlowWindowPacketLimit(2);
        receiver.setIsLearnFlow(true);
        packets.tcp(80, true, false, true, false, false, 1, "10.10.0.1");
        packets.tcp(80, false, true, true, false, false, 2, "10.10.0.1");
        const auto flows = receiver.getFlowLearningSamplesFromQueue();
        QCOMPARE(flows.size(), 1);
        QCOMPARE(flows.first().coefficient(4), 1.);
        packets.advance(std::chrono::minutes(6));
        packets.tcp(80, true, false, true, false, false, 3, "10.10.0.1");
        receiver.setIsLearnTcp(false, detection::LearnProtocol::Http);
        int longest = 0;
        QCOMPARE(receiver.getLearningStrings(detection::LearnProtocol::Http, &longest).size(),
                 sessionLimit + 1);
        QCOMPARE(longest, 1);
    }

    void simultaneousOpenAndCloseKeepOneSessionUntilBothFinSequencesAreAcknowledged() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacketReceiver receiver;
        PacketReceiverFixture packets(receiver);
        TcpObservation event{};
        const auto transmit = [&](bool inbound, bool syn, bool ack, bool fin, unsigned seq, unsigned ackSeq) {
            packets.tcp(80, syn, ack, inbound, false, fin, seq,
                        "10.0.0.8", "192.168.64.3", 0, ackSeq);
            return assignObservation(receiver.takeTcpObservation(), event);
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

    void feedbackForAnEarlierTrainingEpochIsNotSavedOrApplied() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacketReceiver receiver;
        QVERIFY(!receiver.saveTcpFeedback("1", detection::TcpPredictor::Http));
        const auto oldFeedback = readFile("http.feedback");
        QVERIFY(writeFile("http.samples", "#feedback-epoch 33f52b70-30c1-4b95-8fc6-8b2b478752f2\n121212\n"));
        QVERIFY(receiver.saveTcpFeedback("0", detection::TcpPredictor::Http));
        QCOMPARE(readFile("http.feedback"), oldFeedback);
        PacketReceiver restarted;
        QVERIFY(!restarted.saveTcpFeedback("0", detection::TcpPredictor::Http));
    }

    void tcpFeedbackAppendsInPlaceAndDoesNotReplayAnIncompleteLastRecord() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        QVERIFY(writeFile("http.feedback", "2 31\n2 30"));
        PacketReceiver receiver;
        const auto score = [](PacketReceiver &model) {
            PacketReceiverFixture packets(model);
            packets.tcp(80, false, false);
            TcpObservation result{};
            return assignObservation(model.takeTcpObservation(), result) ? result.anomaly : 0.;
        };
        QCOMPARE(score(receiver), 100.);
        QFile openBeforeAppend("http.feedback");
        QVERIFY(openBeforeAppend.open(QIODevice::ReadOnly));
        QVERIFY(!receiver.saveTcpFeedback("1", detection::TcpPredictor::Http));
        const auto stored = readFile("http.feedback");
        QVERIFY(stored.startsWith("2 31\n- "));
        QCOMPARE(openBeforeAppend.readAll(), stored);
        PacketReceiver restarted;
        QCOMPARE(score(restarted), 100.);
    }

    void journalBeyondItsBudgetLeavesThePredictorUsableAndRejectsAnAppend() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        constexpr qint64 limit = 16 * 1024 * 1024;
        QFile journal("http.feedback");
        QVERIFY(journal.open(QIODevice::WriteOnly));
        QVERIFY(journal.resize(limit + 1));
        journal.close();
        PacketReceiver receiver;
        QVERIFY(receiver.tcpModelError().contains("http"));
        QVERIFY(receiver.saveTcpFeedback("1", detection::TcpPredictor::Http));
        QCOMPARE(journal.size(), limit + 1);

        QVERIFY(journal.open(QIODevice::WriteOnly));
        QVERIFY(journal.resize(limit));
        QVERIFY(journal.seek(limit - 1));
        QCOMPARE(journal.write("\n"), qint64(1));
        journal.close();
        QVERIFY(receiver.saveTcpFeedback("1", detection::TcpPredictor::Http));
        QCOMPARE(journal.size(), limit);
        QVERIFY(journal.remove());

        QLockFile lock("http.feedback.lock");
        QVERIFY(lock.tryLock(0));
        QVERIFY(receiver.saveTcpFeedback("1", detection::TcpPredictor::Http));
        lock.unlock();
        QVERIFY(!receiver.saveTcpFeedback("1", detection::TcpPredictor::Http, "2"));
        QVERIFY(readFile("http.feedback").endsWith(" 32 31\n"));
    }

    void tcpTrainingCanStartWithTheServerHalfOfAHandshake() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacketReceiver receiver;
        PacketReceiverFixture packets(receiver);
        receiver.setIsLearnTcp(true, detection::LearnProtocol::Http);
        packets.tcp(80, true, true);
        packets.tcp(80, false, true);
        receiver.setIsLearnTcp(false, detection::LearnProtocol::Http);
        int longest = 0;
        QCOMPARE(receiver.getLearningStrings(detection::LearnProtocol::Http, &longest),
                 (QList<QByteArray>{"32"}));
        QCOMPARE(longest, 2);
    }

    void incompleteOverBudgetTcpRecordingIsExcludedFromTheTrainingSet() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacketReceiver receiver;
        PacketReceiverFixture packets(receiver);
        receiver.setIsLearnTcp(true, detection::LearnProtocol::Http);
        packets.tcp(80, true, false);
        for (int i = 0; i < PacketReceiver::maximumRecordedTcpStates; ++i)
            packets.tcp(80, false, true);
        packets.tcp(80, true, false, true, false, false, 1, "10.0.0.9");
        packets.tcp(80, true, true, false, false, false, 2, "10.0.0.9");
        receiver.setIsLearnTcp(false, detection::LearnProtocol::Http);
        int longest = 0;
        QCOMPARE(receiver.getLearningStrings(detection::LearnProtocol::Http, &longest),
                 (QList<QByteArray>{"13"}));
        QCOMPARE(longest, 2);
    }

    void aFinObservedAfterItsAcknowledgementCanStillCloseTheSession() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacketReceiver receiver;
        PacketReceiverFixture packets(receiver);
        const auto send = [&](bool inbound, bool fin, unsigned sequence, unsigned ack) {
            packets.tcp(80, false, true, inbound, false, fin, sequence,
                        "10.0.0.8", "192.168.64.3", 0, ack);
        };
        send(false, false, 200, 102); // Seen before the peer's FIN is delivered to ADS.
        send(true, true, 101, 200);
        send(false, true, 200, 102);
        send(true, false, 102, 201);
        send(true, false, 102, 201);
        TcpObservation event{};
        for (int packet = 0; packet < 5; ++packet)
            QVERIFY(assignObservation(receiver.takeTcpObservation(), event));
        QCOMPARE(event.states, QByteArray("2"));
    }

    void resetCanAcknowledgeASynWithPayload() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacketReceiver receiver;
        PacketReceiverFixture packets(receiver);
        packets.tcp(80, true, false, true, false, false, 100, "10.0.0.8", "192.168.64.3", 0, 0, 0, 51000, 12);
        packets.tcp(80, false, true, false, true, false, 0, "10.0.0.8", "192.168.64.3", 0, 113);
        packets.tcp(80, false, true);
        TcpObservation event{};
        for (int packet = 0; packet < 3; ++packet)
            QVERIFY(assignObservation(receiver.takeTcpObservation(), event));
        QCOMPARE(event.states, QByteArray("2"));
    }

    void rareFirstTcpStateCanExceedTheThresholdEvenWithAWindowOfSix() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        auto settings = receiverSettings;
        settings.replace("tcp_anomaly_depth=3", "tcp_anomaly_depth=6");
        QVERIFY(writeReceiverFiles(settings));
        PacketReceiver receiver;
        PacketReceiverFixture packets(receiver);
        packets.tcp(80, false, false);
        TcpObservation event{};
        QVERIFY(assignObservation(receiver.takeTcpObservation(), event));
        QCOMPARE(event.states.size(), 1);
        QVERIFY(event.anomaly > receiver.getTcpAnomalyLimit());
    }

    void endpointPortsPreserveBothEndsOfTheNetworkRange() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacketReceiver receiver;
        PacketReceiverFixture packet(receiver);
        packet.tcp(0, true, false, true, false, false, 1, "0.0.0.0", "255.255.255.255", 0, 0, 0, 65535);
        TcpObservation observation;
        QVERIFY(assignObservation(receiver.takeTcpObservation(), observation));
        QCOMPARE(observation.source.address, inet_addr("0.0.0.0"));
        QCOMPARE(observation.destination.address, inet_addr("255.255.255.255"));
        QCOMPARE(observation.source.port, std::uint16_t{0});
        QCOMPARE(observation.destination.port, std::uint16_t{65535});
        const auto reaction = detection::reactionTarget(observation, detection::TcpReactionPorts::Source);
        QVERIFY(reaction);
        QCOMPARE(reaction->sourcePort, std::optional<std::uint16_t>{0});
        observation.direction = detection::ObservedDirection::Unknown;
        QVERIFY(!detection::reactionTarget(observation, detection::TcpReactionPorts::Any));
    }

    void learningPortSelection_data() {
        QTest::addColumn<detection::LearnProtocol>("protocol");
        QTest::addColumn<std::uint16_t>("port");
        QTest::addColumn<bool>("acceptsOther");
        QTest::newRow("http") << detection::LearnProtocol::Http << std::uint16_t{80} << false;
        QTest::newRow("http-alternate") << detection::LearnProtocol::Http << std::uint16_t{8080} << false;
        QTest::newRow("https") << detection::LearnProtocol::Https << std::uint16_t{443} << false;
        QTest::newRow("ftp-data") << detection::LearnProtocol::Ftp << std::uint16_t{20} << false;
        QTest::newRow("ftp-control") << detection::LearnProtocol::Ftp << std::uint16_t{21} << false;
        QTest::newRow("ssh") << detection::LearnProtocol::Ssh << std::uint16_t{22} << false;
        QTest::newRow("telnet") << detection::LearnProtocol::Telnet << std::uint16_t{23} << false;
        QTest::newRow("all") << detection::LearnProtocol::All << std::uint16_t{23} << true;
        QTest::newRow("other") << detection::LearnProtocol::Other << std::uint16_t{50001} << true;
    }

    void learningPortSelection() {
        QFETCH(detection::LearnProtocol, protocol);
        QFETCH(std::uint16_t, port);
        QFETCH(bool, acceptsOther);
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        std::srand(1729);
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacketReceiver receiver;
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
        PacketReceiver receiver;
        PacketReceiverFixture packet(receiver);
        receiver.setIsLearnTcp(true, detection::LearnProtocol::Http);
        packet.tcp(80, true, false);
        packet.tcp(80, true, true, false);
        packet.tcp(80, false, true);
        packet.tcp(22, true, false);

        int maxLength = 0;
        QVERIFY(receiver.getLearningStrings(detection::LearnProtocol::Http, &maxLength).isEmpty());
        receiver.setIsLearnTcp(false, detection::LearnProtocol::Http);
        QCOMPARE(receiver.getLearningStrings(detection::LearnProtocol::Ssh, &maxLength).size(), 0);
        QCOMPARE(receiver.getLearningStrings(detection::LearnProtocol::Http, &maxLength),
                 (QList<QByteArray>{"132"}));
        QCOMPARE(maxLength, 3);
        receiver.clearLearningStrings();
        QVERIFY(receiver.getLearningStrings(detection::LearnProtocol::Http, &maxLength).isEmpty());
        receiver.setIsLearnTcp(true, detection::LearnProtocol::Http);
        packet.tcp(80, false, true);
        receiver.setIsLearnTcp(false, detection::LearnProtocol::Http);
        QVERIFY(receiver.getLearningStrings(detection::LearnProtocol::Http, &maxLength).isEmpty());
    }

    void tcpTrainingStartsAtNewCapturedSessionsAndKeepsOtherDetectorsActive() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacketReceiver receiver;
        PacketReceiverFixture packet(receiver);
        packet.publishUpTo(9);
        receiver.setIsLearnTcp(true, detection::LearnProtocol::Http);
        packet.tcp(80, true, false, true, false, false, 1, "10.0.0.8", "192.168.64.3", 9);
        packet.tcp(80, false, true, true, false, false, 2, "10.0.0.8", "192.168.64.3", 10);
        packet.tcp(22, true, false);
        packet.tcp(80, true, false, true, false, false, 3, "10.0.0.8", "192.168.64.3", 11);
        TcpObservation other{};
        QVERIFY(assignObservation(receiver.takeTcpObservation(), other));
        QCOMPARE(other.predictor, detection::TcpPredictor::Ssh);
        receiver.setIsLearnTcp(false, detection::LearnProtocol::Http);
        int length = 0;
        QCOMPARE(receiver.getLearningStrings(detection::LearnProtocol::Http, &length),
                 (QList<QByteArray>{"1"}));
        QCOMPARE(length, 1);
    }

    void recordingAndDetectionChooseTheSameModelForTwoKnownPorts() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacketReceiver receiver;
        PacketReceiverFixture packets(receiver);
        const auto open = [&](const char *remote, unsigned localPort) {
            packets.tcp(443, true, false, true, false, false, 1, remote, "192.168.64.3", 0, 0, 0, localPort);
        };
        open("10.0.0.8", 80);
        TcpObservation result{};
        QVERIFY(assignObservation(receiver.takeTcpObservation(), result));
        QCOMPARE(result.predictor, detection::TcpPredictor::Http);
        receiver.setIsLearnTcp(true, detection::LearnProtocol::Http);
        open("10.0.0.9", 80);
        open("10.0.0.10", 53000);
        QVERIFY(assignObservation(receiver.takeTcpObservation(), result));
        QCOMPARE(result.predictor, detection::TcpPredictor::Https);
        QVERIFY(!assignObservation(receiver.takeTcpObservation(), result));
        receiver.setIsLearnTcp(false, detection::LearnProtocol::Http);
        int longest = 0;
        QCOMPARE(receiver.getLearningStrings(detection::LearnProtocol::Http, &longest),
                 QList<QByteArray>{"1"});
        QCOMPARE(longest, 1);
    }

    void tcpAnomalyQueueKeepsStateSnapshotsAndPredictorIds() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        std::srand(1729);
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacketReceiver receiver;
        PacketReceiverFixture packet(receiver);
        TcpObservation node{};
        QVERIFY(!assignObservation(receiver.takeTcpObservation(), node));
        const QList<unsigned> ports{80, 21, 443, 22, 23, 12345};
        for (unsigned port : ports) {
            packet.tcp(port, true, false);
            packet.tcp(port, false, true, false);
        }
        for (unsigned port : ports) {
            for (int i = 0; i < 2; ++i) {
                QVERIFY(assignObservation(receiver.takeTcpObservation(), node));
                QCOMPARE(node.source.address, inet_addr(i == 0 ? "10.0.0.8" : "192.168.64.3"));
                QCOMPARE(node.destination.address, inet_addr(i == 0 ? "192.168.64.3" : "10.0.0.8"));
                QCOMPARE(node.source.port, i == 0 ? int(port) : 51000);
                QCOMPARE(node.destination.port, i == 0 ? 51000 : int(port));
                QCOMPARE(node.direction,
                         i == 0 ? detection::ObservedDirection::Input : detection::ObservedDirection::Output);
                QVERIFY(node.anomaly >= 0. && node.anomaly <= 100.);
                QCOMPARE(node.states, i == 0 ? QByteArray("1") : QByteArray("12"));
                using detection::TcpPredictor;
                const auto predictor = port == 80    ? TcpPredictor::Http
                                       : port == 21  ? TcpPredictor::Ftp
                                       : port == 443 ? TcpPredictor::Https
                                       : port == 22  ? TcpPredictor::Ssh
                                       : port == 23  ? TcpPredictor::Telnet
                                                     : TcpPredictor::Common;
                QCOMPARE(node.predictor, predictor);
            }
        }
        QVERIFY(!assignObservation(receiver.takeTcpObservation(), node));
    }

    void sameDirectionAndReversePacketsUseBothSidesOfThePortTuple() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        std::srand(1729);
        QVERIFY(writeReceiverFiles(receiverSettings));

        for (bool firstInbound : {true, false}) {
            PacketReceiver receiver;
            PacketReceiverFixture packet(receiver);
            receiver.setFlowWindowPacketLimit(100);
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
                    TcpObservation anomaly{};
                    QVERIFY(assignObservation(receiver.takeTcpObservation(), anomaly));
                    const bool input = i < 2 ? firstInbound : !firstInbound;
                    QCOMPARE(anomaly.source.port, input ? int(port) : 51000);
                    QCOMPARE(anomaly.destination.port, input ? 51000 : int(port));
                    QVERIFY(std::abs(anomaly.anomaly - 100 * scores[i] / (std::min(i + 1, 3) * repeated)) < 1e-10);
                    QCOMPARE(anomaly.context, i == 3 ? QByteArray("1") : QByteArray());
                }
                TcpObservation unused{};
                QVERIFY(!assignObservation(receiver.takeTcpObservation(), unused));
            }
        }
    }

    void retrainingUpdatesOnlyTheSelectedPredictor_data() {
        QTest::addColumn<detection::TcpPredictor>("predictor");
        QTest::addColumn<unsigned>("port");
        QTest::newRow("http") << detection::TcpPredictor::Http << 8080u;
        QTest::newRow("ftp") << detection::TcpPredictor::Ftp << 20u;
        QTest::newRow("https") << detection::TcpPredictor::Https << 443u;
        QTest::newRow("ssh") << detection::TcpPredictor::Ssh << 22u;
        QTest::newRow("telnet") << detection::TcpPredictor::Telnet << 23u;
        QTest::newRow("common") << detection::TcpPredictor::Common << 10001u;
        QTest::newRow("unknown") << detection::TcpPredictor::Unknown << 80u;
    }

    void retrainingUpdatesOnlyTheSelectedPredictor() {
        QFETCH(detection::TcpPredictor, predictor);
        QFETCH(unsigned, port);
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        std::srand(1729);
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacketReceiver receiver;
        PacketReceiverFixture packet(receiver);
        char sequence[] = "1";
        receiver.saveTcpFeedback(sequence, predictor);
        packet.tcp(port, true, false);
        packet.tcp(port == 80 || port == 8080 ? 443u : 80u, true, false);
        TcpObservation trained{}, other{};
        QVERIFY(assignObservation(receiver.takeTcpObservation(), trained));
        QVERIFY(assignObservation(receiver.takeTcpObservation(), other));

        const double scale = 100. / -std::log(.0001);
        QVERIFY(std::abs(other.anomaly + scale * std::log(0.4969)) < 1e-10);
        const double updated = (.4969 + 2. * (1. - 63. * .0001)) / 3.;
        const double expected =
            predictor == detection::TcpPredictor::Unknown ? other.anomaly : -scale * std::log(updated);
        QVERIFY(std::abs(trained.anomaly - expected) < 1e-10);
    }

    void malformedOrOldFeedbackDoesNotChangeTheReplayOfValidCorrections() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        const QByteArray epoch = "6a0a9ce2-7ccc-48fe-b257-89086489a7cb";
        const auto training = "#feedback-epoch " + epoch + "\n" + readFile("http.samples");
        QVERIFY(writeFile("http.samples", training));
        const auto score = [](PacketReceiver &receiver) {
            PacketReceiverFixture packet(receiver);
            packet.tcp(80, true, false);
            TcpObservation result{};
            return assignObservation(receiver.takeTcpObservation(), result)
                       ? result.anomaly
                       : std::numeric_limits<double>::quiet_NaN();
        };
        PacketReceiver baseline;
        const double baseScore = score(baseline);
        const auto valid = epoch + " 2 - 31\n";
        QVERIFY(writeFile("http.feedback", valid));
        PacketReceiver reference;
        const double expected = score(reference);
        QVERIFY(std::isfinite(expected));
        QVERIFY(expected < baseScore);

        QByteArray corrupt("- 2 - 31\n2 31\n");
        for (const char *entry : {"bad - 31", "-1 - 31", "100 - 31", "inf - 31", "2 - x",
                                  "2 - 317", "2 - ff", "2 x 31", "2 ff 31"})
            corrupt += epoch + ' ' + entry + '\n';
        QVERIFY(writeFile("http.feedback", corrupt + valid));
        PacketReceiver restored;
        QCOMPARE(score(restored), expected);
        const auto before = readFile("http.feedback");
        QVERIFY(restored.saveTcpFeedback("", detection::TcpPredictor::Http));
        QVERIFY(restored.saveTcpFeedback("!", detection::TcpPredictor::Http));
        QVERIFY(restored.saveTcpFeedback("1", detection::TcpPredictor::Http, "!"));
        QVERIFY(restored.saveTcpFeedback("1", detection::TcpPredictor::Unknown));
        QCOMPARE(readFile("http.feedback"), before);
    }
};

QTEST_MAIN(ReceiverTcpTest)
#include "test_receiver_tcp.moc"
