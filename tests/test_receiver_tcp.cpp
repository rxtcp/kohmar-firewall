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
      QVERIFY(receiver.takeTcpObservation(&score));
      QCOMPARE(score.states, QByteArray("1"));

      packets.publishUpTo(2);
      packets.pollAtIdleDeadline();
      packets.tcp(80, false, true, true, false, false, 2, "10.0.0.8", "192.168.64.3", 2);
      QVERIFY(receiver.takeTcpObservation(&score));
      QCOMPARE(score.states, QByteArray("12"));
  }

    void tcpResetAndIdleExpiryStartFreshSequencesAndKeepTrainingData() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacketReceiver receiver;
        PacketReceiverFixture packets(receiver);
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
        PacketReceiver receiver;
        receiver.setFlowWindowPacketLimit(300);
        receiver.setIsLearnTcp(true, LEARN_HTTP);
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
        receiver.setIsLearnTcp(false, LEARN_HTTP);
        int longest = 0;
        QCOMPARE(receiver.getLearningStrings(LEARN_HTTP, &longest).size(), sessionLimit + 1);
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
            return receiver.takeTcpObservation(&event);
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
        QVERIFY(receiver.retrainPredictor("1", 1));
        const auto oldFeedback = readFile("http.feedback");
        QVERIFY(writeFile("http.samples", "#feedback-epoch 33f52b70-30c1-4b95-8fc6-8b2b478752f2\n121212\n"));
        QVERIFY(!receiver.retrainPredictor("0", 1));
        QCOMPARE(readFile("http.feedback"), oldFeedback);
        PacketReceiver restarted;
        QVERIFY(restarted.retrainPredictor("0", 1));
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
            return model.takeTcpObservation(&result) ? result.anomaly : 0.;
        };
        QCOMPARE(score(receiver), 100.);
        QFile openBeforeAppend("http.feedback");
        QVERIFY(openBeforeAppend.open(QIODevice::ReadOnly));
        QVERIFY(receiver.retrainPredictor("1", 1));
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
        QVERIFY(!receiver.retrainPredictor("1", 1));
        QCOMPARE(journal.size(), limit + 1);

        QVERIFY(journal.open(QIODevice::WriteOnly));
        QVERIFY(journal.resize(limit));
        QVERIFY(journal.seek(limit - 1));
        QCOMPARE(journal.write("\n"), qint64(1));
        journal.close();
        QVERIFY(!receiver.retrainPredictor("1", 1));
        QCOMPARE(journal.size(), limit);
        QVERIFY(journal.remove());

        QLockFile lock("http.feedback.lock");
        QVERIFY(lock.tryLock(0));
        QVERIFY(!receiver.retrainPredictor("1", 1));
        lock.unlock();
        QVERIFY(receiver.retrainPredictor("1", 1, "2"));
        QVERIFY(readFile("http.feedback").endsWith(" 32 31\n"));
    }

    void tcpTrainingCanStartWithTheServerHalfOfAHandshake() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        PacketReceiver receiver;
        PacketReceiverFixture packets(receiver);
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
        PacketReceiver receiver;
        PacketReceiverFixture packets(receiver);
        receiver.setIsLearnTcp(true, LEARN_HTTP);
        packets.tcp(80, true, false);
        for (int i = 0; i < PacketReceiver::maximumRecordedTcpStates; ++i)
            packets.tcp(80, false, true);
        packets.tcp(80, true, false, true, false, false, 1, "10.0.0.9");
        packets.tcp(80, true, true, false, false, false, 2, "10.0.0.9");
        receiver.setIsLearnTcp(false, LEARN_HTTP);
        int longest = 0;
        QCOMPARE(receiver.getLearningStrings(LEARN_HTTP, &longest), (QList<QByteArray>{"13"}));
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
            QVERIFY(receiver.takeTcpObservation(&event));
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
            QVERIFY(receiver.takeTcpObservation(&event));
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
        QVERIFY(receiver.takeTcpObservation(&event));
        QCOMPARE(event.states.size(), 1);
        QVERIFY(event.anomaly > receiver.getTcpAnomalyLimit());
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
        PacketReceiver receiver;
        PacketReceiverFixture packet(receiver);
        packet.publishUpTo(9);
        receiver.setIsLearnTcp(true, LEARN_HTTP);
        packet.tcp(80, true, false, true, false, false, 1, "10.0.0.8", "192.168.64.3", 9);
        packet.tcp(80, false, true, true, false, false, 2, "10.0.0.8", "192.168.64.3", 10);
        packet.tcp(22, true, false);
        packet.tcp(80, true, false, true, false, false, 3, "10.0.0.8", "192.168.64.3", 11);
        TcpObservation other{};
        QVERIFY(receiver.takeTcpObservation(&other));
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
        PacketReceiver receiver;
        PacketReceiverFixture packets(receiver);
        const auto open = [&](const char *remote, unsigned localPort) {
            packets.tcp(443, true, false, true, false, false, 1, remote, "192.168.64.3", 0, 0, 0, localPort);
        };
        open("10.0.0.8", 80);
        TcpObservation result{};
        QVERIFY(receiver.takeTcpObservation(&result));
        QCOMPARE(result.predictor, 1);
        receiver.setIsLearnTcp(true, LEARN_HTTP);
        open("10.0.0.9", 80);
        open("10.0.0.10", 53000);
        QVERIFY(receiver.takeTcpObservation(&result));
        QCOMPARE(result.predictor, 3);
        QVERIFY(!receiver.takeTcpObservation(&result));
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
        PacketReceiver receiver;
        PacketReceiverFixture packet(receiver);
        TcpObservation node{};
        QVERIFY(!receiver.takeTcpObservation(&node));
        const QList<unsigned> ports{80, 21, 443, 22, 23, 12345};
        for (unsigned port : ports) {
            packet.tcp(port, true, false);
            packet.tcp(port, false, true, false);
        }
        for (unsigned port : ports) {
            for (int i = 0; i < 2; ++i) {
                QVERIFY(receiver.takeTcpObservation(&node));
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
        QVERIFY(!receiver.takeTcpObservation(&node));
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
                    QVERIFY(receiver.takeTcpObservation(&anomaly));
                    const bool input = i < 2 ? firstInbound : !firstInbound;
                    QCOMPARE(anomaly.src_port, input ? int(port) : 51000);
                    QCOMPARE(anomaly.dest_port, input ? 51000 : int(port));
                    QVERIFY(std::abs(anomaly.anomaly - 100 * scores[i] / (std::min(i + 1, 3) * repeated)) < 1e-10);
                    QCOMPARE(anomaly.context, i == 3 ? QByteArray("1") : QByteArray());
                }
                TcpObservation unused{};
                QVERIFY(!receiver.takeTcpObservation(&unused));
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
        PacketReceiver receiver;
        PacketReceiverFixture packet(receiver);
        char sequence[] = "1";
        receiver.retrainPredictor(sequence, predictor);
        packet.tcp(port, true, false);
        packet.tcp(port == 80 || port == 8080 ? 443u : 80u, true, false);
        TcpObservation trained{}, other{};
        QVERIFY(receiver.takeTcpObservation(&trained));
        QVERIFY(receiver.takeTcpObservation(&other));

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
        const auto score = [](PacketReceiver &receiver) {
            PacketReceiverFixture packet(receiver);
            packet.tcp(80, true, false);
            TcpObservation result{};
            return receiver.takeTcpObservation(&result) ? result.anomaly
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
        QVERIFY(!restored.retrainPredictor("", 1));
        QVERIFY(!restored.retrainPredictor("!", 1));
        QVERIFY(!restored.retrainPredictor("1", 1, "!"));
        QVERIFY(!restored.retrainPredictor("1", 0));
        QCOMPARE(readFile("http.feedback"), before);
    }
};

QTEST_MAIN(ReceiverTcpTest)
#include "test_receiver_tcp.moc"
