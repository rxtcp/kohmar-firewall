#include "Detection/domain/reaction_target.h"
#include "Runtime/adapters/capture_detection.h"
#include "Capture/flow_samples.h"
#include "SOM/som_training_sample.h"
#include "ADS/widgets/alerts/alert_table.h"
#include "Application/alert_reactions.h"
#include "ADS/widgets/alerts/flow_alert_view.h"
#include "ADS/widgets/alerts/tcp_alert_view.h"
#include "Runtime/compose.h"
#include "Runtime/compose_adapters.h"
#include "Policy/application/automatic_rules.h"
#include "ADS/widgets/rules/automatic_rule_table.h"
#include "Capture/packet_receiver.h"
#include "Policy/adapters/netlink/netlink_policy_kernel.h"
#include "Policy/adapters/sqlite/sqlite_rule_row.h"
#include "netlink_fixture.h"
#include "receiver_files.h"

#include <QScopedValueRollback>
#include <QtTest>
#include <arpa/inet.h>
#include <array>
#include <memory>

namespace {
QList<TcpObservation> tcpQueue;
QList<FlowObservation> flowQueue;
qint64 clockMs = 0;
qint64 clockStep = 200;

class TcpObservations {
  public:
    TcpObservations(QObject *parent, QTableWidget *table, AnomalyProcessing &processing,
                    AnomalyTcpFrame *graph, AnomalyProcessing::Settings settings,
                    const detection::TcpReactionPorts &ports)
        : view(parent, table, graph), processing(processing), settings(settings), ports(ports) {}

    void processPending() {
        processing.processTcp(
            settings, ports, [this](double score) { view.showScore(score); },
            [this](const auto &alert) { view.showAlert(alert); });
    }

  private:
    TcpAlertView view;
    AnomalyProcessing &processing;
    AnomalyProcessing::Settings settings;
    const detection::TcpReactionPorts &ports;
};

class FlowObservations {
  public:
    FlowObservations(QObject *parent, QTableWidget *som, QTableWidget *table, AnomalyProcessing &processing,
                     AnomalyTcpFrame *graph, AnomalyProcessing::Settings settings)
        : view(parent, som, table, graph), processing(processing), settings(settings) {}

    void processPending() {
        processing.processFlow(
            settings, [this](double score, int winner) { view.showScore(score, winner); },
            [this](const auto &alert) { view.showAlert(alert); });
    }

  private:
    FlowAlertView view;
    AnomalyProcessing &processing;
    AnomalyProcessing::Settings settings;
};
}

std::optional<TcpObservation>
takeTestTcp(PacketReceiver *) asm("__wrap__ZN14PacketReceiver18takeTcpObservationEv");

std::optional<TcpObservation> takeTestTcp(PacketReceiver *) {
    if (tcpQueue.isEmpty())
        return std::nullopt;
    return tcpQueue.takeFirst();
}

std::optional<FlowObservation>
takeTestFlow(PacketReceiver *) asm("__wrap__ZN14PacketReceiver19takeFlowObservationEv");

std::optional<FlowObservation> takeTestFlow(PacketReceiver *) {
    if (flowQueue.isEmpty())
        return std::nullopt;
    return flowQueue.takeFirst();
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
        receiver = std::make_unique<PacketReceiver>();
        detectors = std::make_unique<CaptureDetection>(*receiver);
        processing = std::make_unique<AnomalyProcessing>(*detectors);
        clockMs = 0;
        clockStep = 200;
    }

    void cleanup() {
        tcpQueue.clear();
        flowQueue.clear();
        processing.reset();
        reactions.reset();
        detectors.reset();
        receiver.reset();
        directory.reset();
    }

    void tcpReaderShowsThresholdMatchesAndEmitsOneRulePerTuple_data() {
        QTest::addColumn<detection::TcpReactionPorts>("dropPorts");
        QTest::addColumn<int>("sourcePort");
        QTest::addColumn<int>("destinationPort");
        QTest::newRow("all") << detection::TcpReactionPorts::Any << -1 << -1;
        QTest::newRow("source") << detection::TcpReactionPorts::Source << 12345 << -1;
        QTest::newRow("destination") << detection::TcpReactionPorts::Destination << -1 << 80;
    }

    void tcpReaderShowsThresholdMatchesAndEmitsOneRulePerTuple() {
        QFETCH(detection::TcpReactionPorts, dropPorts);
        QFETCH(int, sourcePort);
        QFETCH(int, destinationPort);
        char states[] = "121";
        const TcpObservation hit{{inet_addr("192.0.2.1"), 12345},
                                 {inet_addr("198.51.100.2"), 80},
                                 40.,
                                 detection::TcpPredictor::Http,
                                 states,
                                 detection::ObservedDirection::Output,
                                 "2"};
        auto below = hit;
        below.anomaly = 39.;
        tcpQueue = {below, hit, hit};
        QTableWidget anomalies(0, 6);
        QTableWidget generated(0, 6);
        AnomalyTcpFrame graph(nullptr, 40);
        graph.resize(100, 100);
        NetlinkFixture link;
        const SqliteRuleRow candidate{-1,    2,   "192.0.2.1", "198.51.100.2", sourcePort, destinationPort, 1,
                                      _DROP, "-", "-"};
        const auto otherRules = differentRules(candidate);
        int threshold = 40;
        bool generateRules = true;
        AutomaticRules controller(bindPolicyKernel(&link.manager()));
        seedRules(controller, link, otherRules);
        useAutomaticRules(controller, generated, AutomaticRules::Origin::Tcp);
        TcpObservations reader(nullptr, &anomalies, *processing, &graph, {threshold, generateRules},
                               dropPorts);
        reader.processPending();
        QCOMPARE(anomalies.rowCount(), 2);
        QCOMPARE(anomalies.item(0, 1)->text(), QString("40"));
        QCOMPARE(anomalies.item(0, 2)->text(), QString("192.0.2.1"));
        QCOMPARE(anomalies.item(0, 3)->text(), QString("12345"));
        QCOMPARE(anomalies.item(0, 4)->text(), QString("198.51.100.2"));
        QCOMPARE(anomalies.item(0, 5)->text(), QString("80"));
        const auto firstId = alertIdAt(anomalies, 0);
        const auto *alert = processing->history().find(firstId);
        QVERIFY(alert);
        QVERIFY(firstId != alertIdAt(anomalies, 1));
        QCOMPARE(std::get<TcpObservation>(alert->result.detail).states, QByteArray("121"));
        QCOMPARE(std::get<TcpObservation>(alert->result.detail).context, QByteArray("2"));
        QCOMPARE(std::get<TcpObservation>(alert->result.detail).predictor, detection::TcpPredictor::Http);
        QTRY_COMPARE(generated.rowCount(), 1);
        QCOMPARE(generated.item(0, 0)->text(), QString("9"));
        QCOMPARE(controller.installedRules().size(), int(otherRules.size()) + 1);
        QCOMPARE(link.sentCommands().size(), 1);
        QCOMPARE(link.sentCommands().first().action, ADD_RULE_COMMAND);
        QCOMPARE(link.sentCommands().first().ruleId, -9);
        QCOMPARE(link.sentCommands().first().direction, 2u);
        QCOMPARE(link.sentCommands().first().sourcePort, sourcePort);
        QCOMPARE(link.sentCommands().first().destinationPort, destinationPort);
    }

    void flowReaderHighlightsWinnerAndCopiesTheSampleAtThreshold_data() {
        QTest::addColumn<double>("icmpPercentage");
        QTest::addColumn<int>("tcpConnections");
        QTest::addColumn<detection::IpProtocol>("observed");
        QTest::addColumn<unsigned>("protocol");
        QTest::newRow("ICMP") << 71. << 31 << detection::IpProtocol::Icmp << 3u;
        QTest::newRow("TCP") << 70. << 31 << detection::IpProtocol::Tcp << 1u;
        QTest::newRow("mixed") << 70. << 30 << detection::IpProtocol::Other << 0u;
    }

    void flowReaderHighlightsWinnerAndCopiesTheSampleAtThreshold() {
        QFETCH(double, icmpPercentage);
        QFETCH(int, tcpConnections);
        QFETCH(detection::IpProtocol, observed);
        QFETCH(unsigned, protocol);
        clockStep = 600;
        flowQueue = {{20.,
                      tcpConnections,
                      10.,
                      icmpPercentage,
                      2,
                      30.,
                      1,
                      4,
                      40.,
                      4,
                      {protocol ? detection::ObservedDirection::Input : detection::ObservedDirection::Unknown,
                       inet_addr("10.0.0.1"), inet_addr("10.0.0.2"), observed}}};
        flowQueue.first().modelVersion = static_cast<FlowModelVersion>(27);
        QTableWidget som(2, 3);
        for (int row = 0; row < som.rowCount(); ++row)
            for (int column = 0; column < som.columnCount(); ++column)
                som.setItem(row, column, new QTableWidgetItem);
        QTableWidget anomalies(0, 2);
        QTableWidget generated(0, 6);
        AnomalyTcpFrame graph(nullptr, 40);
        graph.resize(100, 100);
        NetlinkFixture link;
        int threshold = 40;
        bool generateRules = true;
        AutomaticRules controller(bindPolicyKernel(&link.manager()));
        useAutomaticRules(controller, generated, AutomaticRules::Origin::Flow);
        FlowObservations reader(nullptr, &som, &anomalies, *processing, &graph, {threshold, generateRules});
        reader.processPending();
        QCOMPARE(som.item(1, 1)->text(), QString("*"));
        QCOMPARE(anomalies.rowCount(), 1);
        QCOMPARE(anomalies.item(0, 1)->text(), QString("40"));
        const auto *alert = processing->history().find(alertIdAt(anomalies, 0));
        QVERIFY(alert);
        QCOMPARE(std::get<FlowObservation>(alert->result.detail).modelVersion,
                 static_cast<FlowModelVersion>(27));
        const auto sample = makeFlowSample(std::get<FlowObservation>(alert->result.detail));
        QCOMPARE(sample.getAnomaly(), 40.);
        QCOMPARE(sample.getDimension(), 8);
        const double features[]{20., 2., icmpPercentage, 30., double(tcpConnections), 10., 1., 4.};
        for (int i = 0; i < 8; ++i)
            QCOMPARE(sample.coefficient(i), features[i]);
        if (!protocol) {
            QCOMPARE(generated.rowCount(), 0);
            QVERIFY(link.sentCommands().isEmpty());
            return;
        }
        QTRY_COMPARE(generated.rowCount(), 1);
        QCOMPARE(link.sentCommands().first().source, QString("10.0.0.1"));
        QCOMPARE(link.sentCommands().first().destination, QString("10.0.0.2"));
        QCOMPARE(controller.installedRules().size(), 1);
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
        const FlowObservation high{20.,
                                   1,
                                   10.,
                                   10.,
                                   2,
                                   30.,
                                   1,
                                   4,
                                   55.,
                                   4,
                                   {detection::ObservedDirection::Input, inet_addr("10.0.0.1"),
                                    inet_addr("10.0.0.2"), detection::IpProtocol::Udp}};
        auto low = high;
        low.anomaly = 39.;
        flowQueue = {low, high};

        QTableWidget som(2, 3), anomalies(0, 2), generated(0, 6);
        AnomalyTcpFrame graph(nullptr, 40);
        NetlinkFixture link;
        SqliteRuleRow duplicate{-2, 1, "10.0.0.1", "10.0.0.2", -1, -1, 2, _DROP, "-", "-"};
        const auto otherRules = differentRules(duplicate);
        QList<SqliteRuleRow> observed(otherRules.begin(), otherRules.end());
        observed.append(duplicate);

        int threshold = 40;
        AutomaticRules controller(bindPolicyKernel(&link.manager()));
        seedRules(controller, link, observed);
        useAutomaticRules(controller, generated, AutomaticRules::Origin::Flow);
        FlowObservations reader(nullptr, &som, &anomalies, *processing, &graph, {threshold, generate});
        reader.processPending();
        QCOMPARE(anomalies.rowCount(), 1);
        QCOMPARE(anomalies.item(0, 1)->text(), QString("55"));
        QCOMPARE(generated.rowCount(), 0);
        QVERIFY(link.sentCommands().isEmpty());
        const auto *alert = processing->history().find(alertIdAt(anomalies, 0));
        QVERIFY(alert);
        QCOMPARE(alert->result.output.score, 55.);
    }

    void flowRuleCanRetryAfterRefusalAndSharesEndpointsWithOtherProtocols() {
        FlowObservation event{20.,
                              0,
                              100.,
                              0.,
                              1,
                              0.,
                              0,
                              20,
                              70.,
                              1,
                              {detection::ObservedDirection::Output, inet_addr("10.0.0.1"),
                               inet_addr("10.0.0.2"), detection::IpProtocol::Udp}};
        QTableWidget som(0, 0), anomalies(0, 2), generated(0, 6);
        AnomalyTcpFrame graph(nullptr, 40);
        NetlinkFixture link;
        SqliteRuleRow tcp{-9, 2, "10.0.0.1", "10.0.0.2", -1, -1, 1, _DROP, "-", "-"};
        int threshold = 40;
        bool generate = true;
        AutomaticRules controller(bindPolicyKernel(&link.manager()));
        seedRules(controller, link, std::array{tcp});
        useAutomaticRules(controller, generated, AutomaticRules::Origin::Flow);
        FlowObservations reader(nullptr, &som, &anomalies, *processing, &graph, {threshold, generate});
        QSignalSpy failure(&controller, &AutomaticRules::error);
        link.acknowledgement = false;
        flowQueue = {event};
        reader.processPending();
        QTRY_COMPARE(failure.size(), 1);
        QCOMPARE(failure.first().at(0).value<AutomaticPolicy::Error>(), AutomaticPolicy::Error::NotConfirmed);
        QCOMPARE(failure.first().at(1).value<policy::RuleId>(), policy::RuleId{-10});
        QCOMPARE(controller.installedRules().size(), 1);
        link.acknowledgement = true;
        flowQueue = {event, event};
        reader.processPending();
        QTRY_COMPARE(generated.rowCount(), 1);
        QCOMPARE(link.sentCommands().size(), 2);
        QCOMPARE(link.sentCommands().last().protocol, 2u);
        QCOMPARE(link.sentCommands().first().ruleId, -10);
        QCOMPARE(link.sentCommands().last().ruleId, -11);
    }

    void rejectedAutomaticRuleCanBeRetried() {
        const TcpObservation event{{inet_addr("10.0.0.1"), 443},
                                   {inet_addr("10.0.0.2"), 50100},
                                   75.,
                                   detection::TcpPredictor::Https,
                                   "12",
                                   detection::ObservedDirection::Input};
        tcpQueue = {event};
        QTableWidget anomalies(0, 6), generated(0, 6);
        AnomalyTcpFrame graph(nullptr, 40);
        NetlinkFixture link;
        int threshold = 40;
        auto ports = detection::TcpReactionPorts::Any;
        bool generate = true;
        AutomaticRules controller(bindPolicyKernel(&link.manager()));
        useAutomaticRules(controller, generated, AutomaticRules::Origin::Tcp);
        TcpObservations reader(nullptr, &anomalies, *processing, &graph, {threshold, generate}, ports);
        QSignalSpy failure(&controller, &AutomaticRules::error);
        link.acknowledgement = false;
        reader.processPending();
        QTRY_COMPARE(failure.size(), 1);
        QCOMPARE(generated.rowCount(), 0);
        tcpQueue = {event};
        link.acknowledgement = true;
        reader.processPending();
        QTRY_COMPARE(generated.rowCount(), 1);
        QCOMPARE(link.sentCommands().size(), 2);
        QCOMPARE(link.sentCommands().first().ruleId, -1);
        QCOMPARE(link.sentCommands().last().ruleId, -2);
    }

    void tcpReaderShowsAnomalyWhenRuleGenerationIsOff() {
        char states[] = "1";
        tcpQueue = {{{inet_addr("192.0.2.1"), 12345},
                     {inet_addr("198.51.100.2"), 80},
                     55.,
                     detection::TcpPredictor::Http,
                     states}};
        QTableWidget anomalies(0, 6), generated(0, 6);
        AnomalyTcpFrame graph(nullptr, 40);
        NetlinkFixture link;
        int threshold = 40;
        auto dropPorts = detection::TcpReactionPorts::Any;
        bool generate = false;
        AutomaticRules controller(bindPolicyKernel(&link.manager()));
        useAutomaticRules(controller, generated, AutomaticRules::Origin::Tcp);
        TcpObservations reader(nullptr, &anomalies, *processing, &graph, {threshold, generate}, dropPorts);
        reader.processPending();
        QCOMPARE(anomalies.rowCount(), 1);
        QVERIFY(controller.installedRules().empty());
        QVERIFY(link.sentCommands().isEmpty());
    }

    void queuedAutomaticRuleWithNoReplyDoesNotBlockMoreAlerts() {
        const TcpObservation event{{inet_addr("192.0.2.1"), 443},
                                   {inet_addr("198.51.100.2"), 50100},
                                   75.,
                                   detection::TcpPredictor::Https,
                                   "12",
                                   detection::ObservedDirection::Input};
        tcpQueue = {event};
        QTableWidget anomalies(0, 6), generated(0, 6);
        AnomalyTcpFrame graph(nullptr, 40);
        NetlinkFixture link;
        link.waitForRuleReply = true;
        int threshold = 40;
        auto ports = detection::TcpReactionPorts::Any;
        bool generate = true;
        AutomaticRules controller(bindPolicyKernel(&link.manager()));
        useAutomaticRules(controller, generated, AutomaticRules::Origin::Tcp);
        TcpObservations reader(nullptr, &anomalies, *processing, &graph, {threshold, generate}, ports);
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
    }

    void automaticRuleWithMissingRepliesStaysVisibleAndIsReconciled() {
        TcpObservation event{{inet_addr("192.0.2.1"), 443},
                             {inet_addr("198.51.100.2"), 50100},
                             75.,
                             detection::TcpPredictor::Https,
                             "12",
                             detection::ObservedDirection::Input};
        tcpQueue = {event};
        QTableWidget anomalies(0, 6), generated(0, 6);
        AnomalyTcpFrame graph(nullptr, 40);
        NetlinkFixture link;
        link.trackRules = true;
        link.lostReplies = 2;
        link.lookupUnreachable = true;
        int threshold = 40;
        auto ports = detection::TcpReactionPorts::Any;
        bool generate = true;
        AutomaticRules controller(bindPolicyKernel(&link.manager()));
        QSignalSpy failure(&controller, &AutomaticRules::error);
        useAutomaticRules(controller, generated, AutomaticRules::Origin::Tcp);
        TcpObservations reader(nullptr, &anomalies, *processing, &graph, {threshold, generate}, ports);
        reader.processPending();
        QTRY_COMPARE(failure.size(), 1);
        QCOMPARE(generated.rowCount(), 1);
        QVERIFY(generated.item(0, 0)->toolTip().contains("Waiting"));
        QCOMPARE(link.dynamicRules.size(), 1);
        QCOMPARE(link.dynamicRules.first().id_rule, -1);
        link.lookupUnreachable = false;
        event.source.address = inet_addr("192.0.2.2");
        tcpQueue = {event};
        reader.processPending();
        QTRY_COMPARE(generated.rowCount(), 2);
        QCOMPARE(link.dynamicRules.size(), 2);
        QCOMPARE(link.dynamicRules.last().id_rule, -2);
        controller.refresh();
        QTRY_COMPARE(controller.installedRules().size(), 2);
        for (int row = 0; row < generated.rowCount(); ++row)
            QVERIFY(generated.item(row, 0)->toolTip().isEmpty());
        withdrawAlert(alertIdAt(anomalies, 0));
        QCOMPARE(link.dynamicRules.size(), 1);
        QCOMPARE(link.dynamicRules.first().id_rule, -2);
    }

    void repeatedAlertsRetainTheRuleAfterTheFirstAlertLeavesHistory() {
        QTableWidget anomalies(0, 6), generated(0, 6);
        AnomalyTcpFrame graph(nullptr, 40);
        NetlinkFixture link;
        link.trackRules = true;
        int threshold = 40;
        auto ports = detection::TcpReactionPorts::Any;
        bool generate = true;
        AutomaticRules controller(bindPolicyKernel(&link.manager()));
        useAutomaticRules(controller, generated, AutomaticRules::Origin::Tcp);
        TcpObservations reader(nullptr, &anomalies, *processing, &graph, {threshold, generate}, ports);
        for (int i = 0; i <= AlertHistory::limit; ++i)
            tcpQueue.append({{inet_addr("192.0.2.1"), 12345},
                             {inet_addr("198.51.100.2"), 80},
                             55.,
                             detection::TcpPredictor::Http,
                             "12",
                             detection::ObservedDirection::Input});
        reader.processPending();
        const auto oldest = alertIdAt(anomalies, 0);
        while (!tcpQueue.isEmpty())
            reader.processPending();
        QTRY_COMPARE(generated.rowCount(), 1);
        QCOMPARE(anomalies.rowCount(), AlertHistory::limit);
        QCOMPARE(link.dynamicRules.size(), 1);
        withdrawAlert(oldest);
        QCOMPARE(link.sentCommands().size(), 1);
        QCOMPARE(link.dynamicRules.size(), 1);
        withdrawAlert(alertIdAt(anomalies, 0));
        QCOMPARE(generated.rowCount(), 0);
        QVERIFY(link.dynamicRules.isEmpty());
    }

    void alertHistoryRetainsOnlyRecentRowsAndTheirOwnFlowSamples() {
        QTableWidget tcp(0, 6), flow(0, 2), som(0, 0);
        AnomalyTcpFrame tcpGraph, flowGraph;
        int threshold = 40;
        auto ports = detection::TcpReactionPorts::Any;
        bool generate = false;
        TcpObservations tcpReader(nullptr, &tcp, *processing, &tcpGraph, {threshold, generate}, ports);
        FlowObservations flowReader(nullptr, &som, &flow, *processing, &flowGraph, {threshold, generate});
        const int limit = AlertHistory::limit;
        for (int i = 0; i < limit + 12; ++i) {
            tcpQueue.append({{inet_addr("192.0.2.1"), static_cast<std::uint16_t>(i)},
                             {inet_addr("198.51.100.2"), 80},
                             55.,
                             detection::TcpPredictor::Http,
                             "12"});
            flowQueue.append({double(i), 1, 10., 10., 2, 30., 1, 4, 55., 4});
        }
        tcpReader.processPending();
        flowReader.processPending();
        const auto firstTcpId = alertIdAt(tcp, 0);
        const auto firstFlowId = alertIdAt(flow, 0);
        QVERIFY(firstTcpId != firstFlowId);
        QVERIFY(processing->history().find(firstTcpId));
        QVERIFY(processing->history().find(firstFlowId));
        while (!tcpQueue.isEmpty() || !flowQueue.isEmpty()) {
            tcpReader.processPending();
            flowReader.processPending();
        }
        QCOMPARE(tcp.rowCount(), limit);
        QCOMPARE(flow.rowCount(), limit);
        QCOMPARE(tcp.item(0, 3)->text(), QString("12"));
        QVERIFY(!processing->history().find(firstTcpId));
        QVERIFY(!processing->history().find(firstFlowId));
        const auto *oldest = processing->history().find(alertIdAt(flow, 0));
        QVERIFY(oldest);
        QCOMPARE(std::get<FlowObservation>(oldest->result.detail).flow_size_average, 12.);
        flow.removeRow(0);
        const auto *next = processing->history().find(alertIdAt(flow, 0));
        QVERIFY(next);
        QCOMPARE(std::get<FlowObservation>(next->result.detail).flow_size_average, 13.);
        QVERIFY(!processing->history().find(alertIdAt(flow, limit - 1)));
    }

    void applicationTimersUpdateTablesOnTheGuiThreadAndStop() {
        QTableWidget tcp(0, 6), flow(0, 2), som(2, 3);
        AnomalyTcpFrame tcpGraph, flowGraph;
        const auto runtime = bindAdsApplication(*receiver, nullptr);
        auto &application = *runtime;
        TcpAlertView tcpReader(nullptr, &tcp, &tcpGraph);
        FlowAlertView flowReader(nullptr, &som, &flow, &flowGraph);
        tcpReader.subscribe(application);
        flowReader.subscribe(application);
        bool tcpInGui = false, flowInGui = false;
        auto checkThread = [&](QTableWidget &table, bool &inGui) {
            connect(table.model(), &QAbstractItemModel::rowsInserted, this,
                    [&inGui] { inGui = QThread::currentThread() == qApp->thread(); },
                    Qt::DirectConnection);
        };
        checkThread(tcp, tcpInGui);
        checkThread(flow, flowInGui);

        tcpQueue = {{{inet_addr("192.0.2.1"), 12345},
                     {inet_addr("198.51.100.2"), 80},
                     55.,
                     detection::TcpPredictor::Http,
                     "12"}};
        flowQueue = {{20., 1, 10., 10., 2, 30., 1, 4, 55., 4}};
        application.startMonitoring();
        QTRY_COMPARE(tcp.rowCount(), 1);
        QTRY_COMPARE(flow.rowCount(), 1);
        QVERIFY(tcpInGui);
        QVERIFY(flowInGui);
        application.stop();
        tcpQueue = {{{inet_addr("192.0.2.1"), 12345},
                     {inet_addr("198.51.100.2"), 80},
                     55.,
                     detection::TcpPredictor::Http,
                     "12"}};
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
  void useAutomaticRules(AutomaticRules &rules, QTableWidget &table, AutomaticRules::Origin origin) {
      reactions = std::make_unique<AlertReactions>(rules);
      processing = std::make_unique<AnomalyProcessing>(*detectors, reactions.get());
      bindAutomaticRuleTable(rules, table, origin);
  }

  void withdrawAlert(AlertId alert) {
      const auto removed = std::make_shared<std::optional<bool>>();
      reactions->withdraw(alert, [removed](bool result) { *removed = result; });
      QTRY_COMPARE(*removed, std::optional{true});
  }

  template <typename Range>
  static void seedRules(AutomaticRules &controller, NetlinkFixture &link, const Range &rules) {
      const QScopedValueRollback track(link.trackRules, true);
      for (const auto &rule : rules)
          QCOMPARE(link.manager().addAutomaticRule({{rule.id_rule}, *parseRuleMatch(rule)}),
                   policy::PublicationResult::Applied);
      QVERIFY(controller.loadInitial());
      link.clearSentCommands();
  }

  static std::array<SqliteRuleRow, 7> differentRules(const SqliteRuleRow &candidate) {
      std::array<SqliteRuleRow, 7> result{};
      result.fill(candidate);
      for (size_t i = 0; i < result.size(); ++i)
          result[i].id_rule = candidate.id_rule - 1 - int(i);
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
    std::unique_ptr<PacketReceiver> receiver;
    std::unique_ptr<CaptureDetection> detectors;
    std::unique_ptr<AlertReactions> reactions;
    std::unique_ptr<AnomalyProcessing> processing;
};

QTEST_MAIN(ReaderTest)
#include "test_readers.moc"
