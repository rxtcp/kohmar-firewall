#include "ADS/anomaly_reader_flow.h"
#include "ADS/anomaly_reader_tcp.h"
#include "ADS/automatic_rules.h"
#include "netlink_fixture.h"
#include "receiver_files.h"

#include <QtTest>
#include <array>
#include <memory>

namespace {
QList<AnomalyNodeTCP> tcpQueue;
QList<AnomalyNodeFlow> flowQueue;
qint64 clockMs = 0;
qint64 clockStep = 200;
}

extern "C" bool
__wrap__ZN13PacksReceiver22getTcpAnomalyFromQueueEP14AnomalyNodeTCP(PacksReceiver *, AnomalyNodeTCP *node) {
    if (tcpQueue.isEmpty())
        return false;
    *node = tcpQueue.takeFirst();
    return true;
}

extern "C" bool
__wrap__ZN13PacksReceiver23getFlowAnomalyFromQueueEP15AnomalyNodeFlow(PacksReceiver *, AnomalyNodeFlow *node) {
    if (flowQueue.isEmpty())
        return false;
    *node = flowQueue.takeFirst();
    return true;
}

QDateTime currentTestTime() asm("__wrap__ZN9QDateTime15currentDateTimeEv");

QDateTime currentTestTime() {
    clockMs += clockStep;
    return QDateTime::fromMSecsSinceEpoch(clockMs, Qt::UTC);
}

class ReaderTest : public QObject {
    Q_OBJECT

private slots:
    void init() {
        directory = std::make_unique<TemporaryWorkingDirectory>();
        QVERIFY(directory->enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        std::srand(1729);
        receiver = std::make_unique<PacksReceiver>();
        clockMs = 0;
        clockStep = 200;
    }

    void cleanup() {
        tcpQueue.clear();
        flowQueue.clear();
        receiver.reset();
        directory.reset();
    }

    void tcpReaderShowsThresholdMatchesAndEmitsOneRulePerTuple_data() {
        QTest::addColumn<int>("dropPorts");
        QTest::addColumn<int>("sourcePort");
        QTest::addColumn<int>("destinationPort");
        QTest::newRow("all") << TCP_DROP_ALL_PORTS << -1 << -1;
        QTest::newRow("source") << TCP_DROP_SRC_PORT_ONLY << 12345 << -1;
        QTest::newRow("destination") << TCP_DROP_DEST_PORT_ONLY << -1 << 80;
    }

    void tcpReaderShowsThresholdMatchesAndEmitsOneRulePerTuple() {
        QFETCH(int, dropPorts);
        QFETCH(int, sourcePort);
        QFETCH(int, destinationPort);
        char states[] = "121";
        const AnomalyNodeTCP hit{inet_addr("192.0.2.1"), inet_addr("198.51.100.2"),
                                 12345, 80, _TCP, 40., 1, states, 2};
        auto below = hit;
        below.anomaly = 39.;
        tcpQueue = {below, hit, hit};
        QTableWidget anomalies(0, 8);
        QTableWidget generated(0, 6);
        AnomalyTcpFrame graph(nullptr, 40);
        graph.resize(100, 100);
        NetlinkFixture link;
        UnixSemaphore settingsLock;
        const Rule candidate{-1, 2, "192.0.2.1", "198.51.100.2",
                             sourcePort, destinationPort, 1, _DROP, "-", "-"};
        auto otherRules = differentRules(candidate);
        QList<Rule *> rules;
        for (auto &rule : otherRules)
            rules.append(&rule);
        int threshold = 40, id = -1;
        bool generateRules = true;
        AutomaticRules controller(rules, &link.manager(), id);
        AnomalyReaderTcp reader(nullptr, &anomalies, &generated, receiver.get(), &graph,
                                &controller, &threshold, &generateRules, &settingsLock, &dropPorts);
        reader.processPending();
        QCOMPARE(anomalies.rowCount(), 2);
        QCOMPARE(anomalies.item(0, 1)->text(), QString("40"));
        QCOMPARE(anomalies.item(0, 2)->text(), QString("192.0.2.1"));
        QCOMPARE(anomalies.item(0, 3)->text(), QString("12345"));
        QCOMPARE(anomalies.item(0, 4)->text(), QString("198.51.100.2"));
        QCOMPARE(anomalies.item(0, 5)->text(), QString("80"));
        QCOMPARE(anomalies.item(0, 6)->text(), QString("121"));
        QCOMPARE(anomalies.item(0, 7)->text(), QString("1"));
        QTRY_COMPARE(generated.rowCount(), 1);
        QCOMPARE(generated.item(0, 0)->text(), QString("1"));
        QCOMPARE(rules.size(), int(otherRules.size()) + 1);
        std::unique_ptr<Rule> rule(rules.last());
        QCOMPARE(id, -2);
        QCOMPARE(link.sentCommands().size(), 1);
        QCOMPARE(link.sentCommands().first().action, ADD_RULE_COMMAND);
        QCOMPARE(link.sentCommands().first().ruleId, -1);
        QCOMPARE(link.sentCommands().first().direction, 2u);
        QCOMPARE(link.sentCommands().first().sourcePort, sourcePort);
        QCOMPARE(link.sentCommands().first().destinationPort, destinationPort);
    }

    void flowReaderHighlightsWinnerAndCopiesTheSampleAtThreshold_data() {
        QTest::addColumn<double>("icmpPercentage");
        QTest::addColumn<int>("tcpConnections");
        QTest::addColumn<unsigned>("protocol");
        QTest::newRow("ICMP") << 71. << 31 << 3u;
        QTest::newRow("TCP") << 70. << 31 << 1u;
        QTest::newRow("mixed") << 70. << 30 << 0u;
    }

    void flowReaderHighlightsWinnerAndCopiesTheSampleAtThreshold() {
        QFETCH(double, icmpPercentage);
        QFETCH(int, tcpConnections);
        QFETCH(unsigned, protocol);
        clockStep = 600;
        flowQueue = {{20., tcpConnections, 10., icmpPercentage, 2, 30., 1, 4, 40., 4,
                      {protocol ? 1u : 0u, inet_addr("10.0.0.1"), inet_addr("10.0.0.2"), protocol}}};
        QTableWidget som(2, 3);
        for (int row = 0; row < som.rowCount(); ++row)
            for (int column = 0; column < som.columnCount(); ++column)
                som.setItem(row, column, new QTableWidgetItem);
        QTableWidget anomalies(0, 3);
        QTableWidget generated(0, 6);
        AnomalyTcpFrame graph(nullptr, 40);
        graph.resize(100, 100);
        NetlinkFixture link;
        UnixSemaphore settingsLock;
        QList<Rule *> rules;
        int threshold = 40, id = -1;
        bool generateRules = true;
        AutomaticRules controller(rules, &link.manager(), id);
        AnomalyReaderFlow reader(nullptr, &som, &anomalies, &generated, receiver.get(),
                                 &graph, &controller, &threshold, &generateRules, &settingsLock);
        reader.processPending();
        QCOMPARE(som.item(1, 1)->text(), QString("*"));
        QCOMPARE(anomalies.rowCount(), 1);
        QCOMPARE(anomalies.item(0, 1)->text(), QString("40"));
        const auto sample = reader.getSample(0);
        QVERIFY(sample);
        QCOMPARE(sample->getAnomaly(), 40.);
        QCOMPARE(sample->getDimension(), 8);
        const double features[]{20., 2., icmpPercentage, 30., double(tcpConnections), 10., 1., 4.};
        for (int i = 0; i < 8; ++i)
            QCOMPARE(sample->getKoeff(i), features[i]);
        if (!protocol) {
            QCOMPARE(generated.rowCount(), 0);
            QVERIFY(link.sentCommands().isEmpty());
            return;
        }
        QTRY_COMPARE(generated.rowCount(), 1);
        QCOMPARE(link.sentCommands().first().source, QString("10.0.0.1"));
        QCOMPARE(link.sentCommands().first().destination, QString("10.0.0.2"));
        QCOMPARE(id, -2);
        QCOMPARE(rules.size(), 1);
        std::unique_ptr<Rule> rule(rules.first());
        QCOMPARE(link.sentCommands().size(), 1);
        QCOMPARE(link.sentCommands().first().protocol, protocol);
        QCOMPARE(link.sentCommands().first().sourcePort, -1);
        QCOMPARE(link.sentCommands().first().destinationPort, -1);
    }

    void flowReaderSkipsLowScoresAndRespectsDisabledRuleGeneration_data() {
        QTest::addColumn<bool>("generate");
        QTest::newRow("no automatic rules") << false;
        QTest::newRow("duplicate rule") << true;
    }

    void flowReaderSkipsLowScoresAndRespectsDisabledRuleGeneration() {
        QFETCH(bool, generate);
        clockStep = 10;
        const AnomalyNodeFlow high{20., 1, 10., 10., 2, 30., 1, 4, 55., 4,
                                   {1, inet_addr("10.0.0.1"), inet_addr("10.0.0.2"), 2}};
        auto low = high;
        low.anomaly = 39.;
        flowQueue = {low, high};

        QTableWidget som(2, 3), anomalies(0, 3), generated(0, 6);
        AnomalyTcpFrame graph(nullptr, 40);
        NetlinkFixture link;
        UnixSemaphore settingsLock;
        Rule duplicate{-2, 1, "10.0.0.1", "10.0.0.2", -1, -1, 2, _DROP, "-", "-"};
        auto otherRules = differentRules(duplicate);
        QList<Rule *> rules;
        for (auto &rule : otherRules)
            rules.append(&rule);
        rules.append(&duplicate);

        int threshold = 40, id = -1;
        AutomaticRules controller(rules, &link.manager(), id);
        AnomalyReaderFlow reader(nullptr, &som, &anomalies, &generated, receiver.get(),
                                 &graph, &controller, &threshold, &generate, &settingsLock);
        reader.processPending();
        QCOMPARE(anomalies.rowCount(), 1);
        QCOMPARE(anomalies.item(0, 1)->text(), QString("55"));
        QCOMPARE(generated.rowCount(), 0);
        QVERIFY(link.sentCommands().isEmpty());
        const auto sample = reader.getSample(0);
        QVERIFY(sample);
        QCOMPARE(sample->getAnomaly(), 55.);
    }

    void flowRuleCanRetryAfterRefusalAndSharesEndpointsWithOtherProtocols() {
        AnomalyNodeFlow event{20., 0, 100., 0., 1, 0., 0, 20, 70., 1,
                              {2, inet_addr("10.0.0.1"), inet_addr("10.0.0.2"), 2}};
        QTableWidget som(0, 0), anomalies(0, 3), generated(0, 6);
        AnomalyTcpFrame graph(nullptr, 40);
        NetlinkFixture link;
        UnixSemaphore settingsLock;
        Rule tcp{-9, 2, "10.0.0.1", "10.0.0.2", -1, -1, 1, _DROP, "-", "-"};
        QList<Rule *> rules{&tcp};
        int threshold = 40, id = -1;
        bool generate = true;
        AutomaticRules controller(rules, &link.manager(), id);
        AnomalyReaderFlow reader(nullptr, &som, &anomalies, &generated, receiver.get(), &graph,
                                 &controller, &threshold, &generate, &settingsLock);
        QSignalSpy failure(&controller, &AutomaticRules::error);
        link.acknowledgement = false;
        flowQueue = {event};
        reader.processPending();
        QTRY_COMPARE(failure.size(), 1);
        QCOMPARE(id, -2);
        QCOMPARE(rules.size(), 1);
        link.acknowledgement = true;
        flowQueue = {event, event};
        reader.processPending();
        QTRY_COMPARE(generated.rowCount(), 1);
        QCOMPARE(id, -3);
        QCOMPARE(link.sentCommands().size(), 2);
        QCOMPARE(link.sentCommands().last().protocol, 2u);
        delete rules.takeLast();
    }

    void rejectedAutomaticRuleCanBeRetried() {
        const AnomalyNodeTCP event{inet_addr("10.0.0.1"), inet_addr("10.0.0.2"),
                                   443, 50100, _TCP, 75., 3, "12", 1};
        tcpQueue = {event};
        QTableWidget anomalies(0, 8), generated(0, 6);
        AnomalyTcpFrame graph(nullptr, 40);
        NetlinkFixture link;
        UnixSemaphore settingsLock;
        QList<Rule *> rules;
        int threshold = 40, id = -1, ports = TCP_DROP_ALL_PORTS;
        bool generate = true;
        AutomaticRules controller(rules, &link.manager(), id);
        AnomalyReaderTcp reader(nullptr, &anomalies, &generated, receiver.get(), &graph,
                                &controller, &threshold, &generate, &settingsLock, &ports);
        QSignalSpy failure(&controller, &AutomaticRules::error);
        link.acknowledgement = false;
        reader.processPending();
        QTRY_COMPARE(failure.size(), 1);
        QCOMPARE(generated.rowCount(), 0);
        QCOMPARE(id, -2);
        tcpQueue = {event};
        link.acknowledgement = true;
        reader.processPending();
        QTRY_COMPARE(generated.rowCount(), 1);
        QCOMPARE(link.sentCommands().size(), 2);
        qDeleteAll(rules);
    }

    void tcpReaderShowsAnomalyWhenRuleGenerationIsOff() {
        char states[] = "1";
        tcpQueue = {{inet_addr("192.0.2.1"), inet_addr("198.51.100.2"),
                     12345, 80, _TCP, 55., 1, states}};
        QTableWidget anomalies(0, 8), generated(0, 6);
        AnomalyTcpFrame graph(nullptr, 40);
        NetlinkFixture link;
        UnixSemaphore settingsLock;
        QList<Rule *> rules;
        int threshold = 40, id = -1, dropPorts = TCP_DROP_ALL_PORTS;
        bool generate = false;
        AutomaticRules controller(rules, &link.manager(), id);
        AnomalyReaderTcp reader(nullptr, &anomalies, &generated, receiver.get(), &graph,
                                &controller, &threshold, &generate, &settingsLock, &dropPorts);
        reader.processPending();
        QCOMPARE(anomalies.rowCount(), 1);
        QVERIFY(rules.isEmpty());
        QVERIFY(link.sentCommands().isEmpty());
    }

    void queuedAutomaticRuleWithNoReplyDoesNotBlockMoreAlerts() {
        const AnomalyNodeTCP event{inet_addr("192.0.2.1"), inet_addr("198.51.100.2"),
                                   443, 50100, _TCP, 75., 3, "12", 1};
        tcpQueue = {event};
        QTableWidget anomalies(0, 8), generated(0, 6);
        AnomalyTcpFrame graph(nullptr, 40);
        NetlinkFixture link;
        link.waitForRuleReply = true;
        UnixSemaphore settings;
        QList<Rule *> rules;
        int threshold = 40, id = -1, ports = TCP_DROP_ALL_PORTS;
        bool generate = true;
        AutomaticRules controller(rules, &link.manager(), id);
        AnomalyReaderTcp reader(nullptr, &anomalies, &generated, receiver.get(), &graph,
                                &controller, &threshold, &generate, &settings, &ports);
        reader.processPending();
        QVERIFY(link.awaitingReply.tryAcquire(1, 1000));
        QCOMPARE(generated.rowCount(), 0);
        tcpQueue = {event};
        reader.processPending();
        QCOMPARE(anomalies.rowCount(), 2);
        QCOMPARE(generated.rowCount(), 0);
        link.continueReply.release();
        QTRY_COMPARE(generated.rowCount(), 1);
        QCOMPARE(link.sentCommands().size(), 1);
        qDeleteAll(rules);
    }

    void automaticRuleWithMissingRepliesStaysVisibleAndIsReconciled() {
        AnomalyNodeTCP event{inet_addr("192.0.2.1"), inet_addr("198.51.100.2"),
                             443, 50100, _TCP, 75., 3, "12", 1};
        tcpQueue = {event};
        QTableWidget anomalies(0, 8), generated(0, 6);
        AnomalyTcpFrame graph(nullptr, 40);
        NetlinkFixture link;
        link.trackRules = true;
        link.lostReplies = 2;
        link.lookupUnreachable = true;
        UnixSemaphore settings;
        QList<Rule *> rules;
        int threshold = 40, id = -1, ports = TCP_DROP_ALL_PORTS;
        bool generate = true;
        AutomaticRules controller(rules, &link.manager(), id);
        QSignalSpy failure(&controller, &AutomaticRules::error);
        AnomalyReaderTcp reader(nullptr, &anomalies, &generated, receiver.get(), &graph,
                                &controller, &threshold, &generate, &settings, &ports);
        reader.processPending();
        QTRY_COMPARE(failure.size(), 1);
        QCOMPARE(generated.rowCount(), 1);
        QVERIFY(generated.item(0, 0)->toolTip().contains("Waiting"));
        QCOMPARE(link.dynamicRules.size(), 1);
        QCOMPARE(link.dynamicRules.first().id_rule, -1);
        link.lookupUnreachable = false;
        event.src_ip = inet_addr("192.0.2.2");
        tcpQueue = {event};
        reader.processPending();
        QTRY_COMPARE(generated.rowCount(), 2);
        QCOMPARE(link.dynamicRules.size(), 2);
        QCOMPARE(link.dynamicRules.last().id_rule, -2);
        controller.refresh();
        QTRY_COMPARE(rules.size(), 2);
        for (int row = 0; row < generated.rowCount(); ++row)
            QVERIFY(generated.item(row, 0)->toolTip().isEmpty());
        QVERIFY(controller.revoke(*anomalies.item(0, 0), generated));
        QCOMPARE(link.dynamicRules.size(), 1);
        QCOMPARE(link.dynamicRules.first().id_rule, -2);
        qDeleteAll(rules);
    }

    void repeatedAlertsRetainTheRuleAfterTheFirstAlertLeavesHistory() {
        QTableWidget anomalies(0, 8), generated(0, 6);
        AnomalyTcpFrame graph(nullptr, 40);
        NetlinkFixture link;
        link.trackRules = true;
        UnixSemaphore settings;
        QList<Rule *> rules;
        int threshold = 40, id = -1, ports = TCP_DROP_ALL_PORTS;
        bool generate = true;
        AutomaticRules controller(rules, &link.manager(), id);
        AnomalyReaderTcp reader(nullptr, &anomalies, &generated, receiver.get(), &graph,
                               &controller, &threshold, &generate, &settings, &ports);
        for (int i = 0; i <= AutomaticRules::alertHistoryLimit; ++i)
            tcpQueue.append({inet_addr("192.0.2.1"), inet_addr("198.51.100.2"),
                             12345, 80, _TCP, 55., 1, "12", 1});
        while (!tcpQueue.isEmpty())
            reader.processPending();
        QTRY_COMPARE(generated.rowCount(), 1);
        QCOMPARE(anomalies.rowCount(), AutomaticRules::alertHistoryLimit);
        QVERIFY(controller.revoke(*anomalies.item(0, 0), generated));
        QCOMPARE(generated.rowCount(), 0);
        QVERIFY(link.dynamicRules.isEmpty());
    }

    void alertHistoryRetainsOnlyRecentRowsAndTheirOwnFlowSamples() {
        QTableWidget tcp(0, 8), flow(0, 3), som(0, 0), generated(0, 6);
        AnomalyTcpFrame tcpGraph, flowGraph;
        UnixSemaphore settings;
        int threshold = 40, ports = TCP_DROP_ALL_PORTS;
        bool generate = false;
        AnomalyReaderTcp tcpReader(nullptr, &tcp, &generated, receiver.get(), &tcpGraph,
                                   nullptr, &threshold, &generate, &settings, &ports);
        AnomalyReaderFlow flowReader(nullptr, &som, &flow, &generated, receiver.get(), &flowGraph,
                                     nullptr, &threshold, &generate, &settings);
        const int limit = AutomaticRules::alertHistoryLimit;
        for (int i = 0; i < limit + 12; ++i) {
            tcpQueue.append({inet_addr("192.0.2.1"), inet_addr("198.51.100.2"), i, 80, _TCP, 55., 1, "12"});
            flowQueue.append({double(i), 1, 10., 10., 2, 30., 1, 4, 55., 4});
        }
        while (!tcpQueue.isEmpty() || !flowQueue.isEmpty()) {
            tcpReader.processPending();
            flowReader.processPending();
        }
        QCOMPARE(tcp.rowCount(), limit);
        QCOMPARE(flow.rowCount(), limit);
        QCOMPARE(tcp.item(0, 3)->text(), QString("12"));
        const auto oldest = flowReader.getSample(0);
        QVERIFY(oldest);
        QCOMPARE(oldest->getKoeff(0), 12.);
        flow.removeRow(0);
        const auto next = flowReader.getSample(0);
        QVERIFY(next);
        QCOMPARE(next->getKoeff(0), 13.);
        QVERIFY(!flowReader.getSample(limit - 1));
    }

    void readerTimersUpdateTablesOnTheGuiThreadAndStop() {
        QTableWidget tcp(0, 8), flow(0, 3), som(2, 3), generated(0, 6);
        AnomalyTcpFrame tcpGraph, flowGraph;
        UnixSemaphore settingsLock;
        int threshold = 40, dropPorts = TCP_DROP_ALL_PORTS;
        bool generate = false;
        AnomalyReaderTcp tcpReader(nullptr, &tcp, &generated, receiver.get(), &tcpGraph,
                                   nullptr, &threshold, &generate, &settingsLock, &dropPorts);
        AnomalyReaderFlow flowReader(nullptr, &som, &flow, &generated, receiver.get(),
                                     &flowGraph, nullptr, &threshold, &generate, &settingsLock);
        bool tcpInGui = false, flowInGui = false;
        auto checkThread = [&](QTableWidget &table, bool &inGui) {
            connect(table.model(), &QAbstractItemModel::rowsInserted, this,
                    [&inGui] { inGui = QThread::currentThread() == qApp->thread(); },
                    Qt::DirectConnection);
        };
        checkThread(tcp, tcpInGui);
        checkThread(flow, flowInGui);

        tcpQueue = {{inet_addr("192.0.2.1"), inet_addr("198.51.100.2"),
                     12345, 80, _TCP, 55., 1, "12"}};
        flowQueue = {{20., 1, 10., 10., 2, 30., 1, 4, 55., 4}};
        tcpReader.start();
        flowReader.start();
        QTRY_COMPARE(tcp.rowCount(), 1);
        QTRY_COMPARE(flow.rowCount(), 1);
        QVERIFY(tcpInGui);
        QVERIFY(flowInGui);
        tcpReader.stop();
        flowReader.stop();
        tcpQueue = {{inet_addr("192.0.2.1"), inet_addr("198.51.100.2"),
                     12345, 80, _TCP, 55., 1, "12"}};
        flowQueue = {{20., 1, 10., 10., 2, 30., 1, 4, 55., 4}};
        QTest::qWait(120);
        QCOMPARE(tcp.rowCount(), 1);
        QCOMPARE(flow.rowCount(), 1);
    }

    void graphSamplesContinuousTraffic() {
        AnomalyTcpFrame graph(nullptr, 40);
        graph.resize(80, 100);
        graph.paintGraphic();
        clockStep = 10;
        for (int i = 0; i < 60; ++i)
            graph.addPoint(25.);
        const auto image = graph.grab().toImage();
        bool found = false;
        for (int x = 20; x < 40; ++x)
            found |= image.pixelColor(x, 71) == QColor(Qt::blue);
        QVERIFY(found);
    }

    void graphKeepsLaterPeaksAndDrawsTheFullScoreRange() {
        AnomalyTcpFrame graph(nullptr, 40);
        graph.resize(64, 100);
        graph.paintGraphic();
        clockStep = 10;
        graph.addPoint(0.);
        QCOMPARE(graph.grab().toImage().pixelColor(20, 94), QColor(Qt::blue));
        graph.addPoint(150.);
        QCOMPARE(graph.grab().toImage().pixelColor(20, 4), QColor(Qt::blue));
        QCOMPARE(graph.grab().toImage().pixelColor(20, 94), QColor(Qt::white));

        clockStep = 200;
        for (int i = 0; i < 18; ++i)
            graph.addPoint(150.);
        graph.addPoint(25.);
        const auto scrolled = graph.grab().toImage();
        QCOMPARE(scrolled.pixelColor(40, 4), QColor(Qt::blue));
    }

private:
    static std::array<Rule, 7> differentRules(const Rule &candidate) {
        std::array<Rule, 7> result{};
        result.fill(candidate);
        result[0].action = _ACCEPT;
        result[1].in_out = candidate.in_out == 1 ? 2 : 1;
        result[2].ip_dest = "203.0.113.5";
        result[3].ip_src = "203.0.113.7";
        result[4].port_dest = 441;
        result[5].port_src = 442;
        result[6].proto = candidate.proto == 1 ? 2 : 1;
        return result;
    }

    std::unique_ptr<TemporaryWorkingDirectory> directory;
    std::unique_ptr<PacksReceiver> receiver;
};

QTEST_MAIN(ReaderTest)
#include "test_readers.moc"
