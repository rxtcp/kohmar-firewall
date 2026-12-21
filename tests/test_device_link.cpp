#include "ADS/daemon/device_client.h"
#include "Capture/packet_receiver.h"
#include "netlink_fixture.h"
#include "runtime_client_fixture.h"

#include <QDateTime>
#include <QDir>
#include <QEventLoop>
#include <QFile>
#include <QJsonDocument>
#include <QSocketNotifier>
#include <QTimer>
#include <QtTest>
#include <QUuid>
#include <algorithm>
#include <unistd.h>

class DeviceLinkTest : public QObject {
    Q_OBJECT

  private slots:
    void sharedContractUsesStableAcknowledgement() {
        QFile requestFile(KOHMAR_CONTRACTS "/v1/exchange.json");
        QFile replyFile(KOHMAR_CONTRACTS "/v1/reply.json");
        QVERIFY(requestFile.open(QIODevice::ReadOnly));
        QVERIFY(replyFile.open(QIODevice::ReadOnly));
        const auto request = QJsonDocument::fromJson(requestFile.readAll()).object();
        const auto reply = QJsonDocument::fromJson(replyFile.readAll()).object();
        const auto events = request.value("events").toArray();
        QCOMPARE(reply.value("ack_sequence"), events.last().toObject().value("sequence"));
        auto encoded =
            device::exchange(request.value("device_id").toString(), reply.value("boot_id").toString(),
                             request.value("snapshot").toObject(), events, {"telemetry"});
        encoded.insert("observed_at", request.value("observed_at"));
        QCOMPARE(encoded, request);
    }

    void deviceWirePreservesTypedValuesAndRequiresAnEnabledFormat() {
        const QJsonObject frame{
            {"version", 1},
            {"sequence", qint64{9007199254740993}},
            {"values", QJsonArray{true, false, 1.25, QJsonValue::Null, QString::fromUtf8("правило")}}};
        const auto json = device::wireFormat(u"json");
        QVERIFY(json);
        QCOMPARE(device::decodeFrame(*json, device::encodeFrame(*json, frame)), frame);
        QVERIFY(!device::wireFormat(u"unknown"));
        const auto protobuf = device::wireFormat(u"protobuf");
#ifdef KOHMAR_TEST_DEVICE_PROTOBUF
        QVERIFY(protobuf);
        auto bytes = device::encodeFrame(*protobuf, frame);
        QVERIFY(!bytes.isEmpty());
        QCOMPARE(device::decodeFrame(*protobuf, bytes), frame);
        bytes.chop(1);
        QVERIFY(device::decodeFrame(*protobuf, bytes).isEmpty());
        QVERIFY(device::decodeFrame(*protobuf, device::encodeFrame(*json, frame)).isEmpty());
#else
        QVERIFY(!protobuf);
#endif
    }

    void trafficCountersProduceRatesAndDiscardResets() {
        const auto first = device::TrafficSample::parse(
            "traffic_in_packets 10\ntraffic_out_packets 20\ntraffic_in_bytes 500\ntraffic_out_bytes "
            "1000\ntraffic_allowed 22\ntraffic_blocked 8\n");
        QVERIFY(first);
        const auto second = device::TrafficSample::parse(
            "traffic_in_packets 14\ntraffic_out_packets 24\ntraffic_in_bytes 1000\ntraffic_out_bytes "
            "2000\ntraffic_allowed 28\ntraffic_blocked 10\n");
        QVERIFY(second);
        QCOMPARE(second->view(first, 2000).value("in_bps").toDouble(), 2000.0);
        QCOMPARE(second->view(first, 2000).value("blocked_pps").toDouble(), 1.0);
        QVERIFY(!first->view(second, 2000).contains("in_bps"));
        QVERIFY(!device::TrafficSample::parse("traffic_in_packets 100"));
    }

    void queuePreservesUnacknowledgedEventsAndReportsOverflow() {
        device::Events events;
        for (int index = 0; index < device::maxEvents + 1; ++index)
            events.append("rule_status", {{"rule_id", -1}});
        const auto first = events.batch();
        QCOMPARE(first.size(), device::maxBatch);
        QCOMPARE(events.batch(), first);
        QCOMPARE(events.droppedCount(), QString("1"));
        events.acknowledge(first.last().toObject().value("sequence").toString());
        QCOMPARE(events.batch().first().toObject().value("sequence").toString(),
                 QString::number(device::maxBatch + 1));
    }

    void expiredAndForeignCommandsDoNotReachTheKernel() {
        using namespace runtime_client_fixture;
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeInputs());
        NetlinkFixture link;
        const auto application = composeAdsApplication(createCapture(), link.takeManager());
        device::Commands commands(*application, "lab", "6a199860-0224-4361-9562-9682b8944162",
                                  "commands.json");
        const QJsonObject expired{{"command_id", "314add70-579b-44af-9a9c-fa6f6785437e"},
                                  {"device_id", "lab"},
                                  {"type", "filter"},
                                  {"expires_at", "2000-01-01T00:00:00.000Z"},
                                  {"parameters", QJsonObject{{"enabled", true}}}};
        auto foreign = expired;
        foreign.insert("command_id", "8d77f790-3774-49d2-bf46-712deaadc261");
        foreign.insert("device_id", "other");
        foreign.insert("expires_at", QDateTime::currentDateTimeUtc().addSecs(30).toString(Qt::ISODateWithMs));
        link.clearSentCommands();
        commands.receive({foreign, expired}, {});
        const auto outcomes = commands.results();
        QCOMPARE(outcomes.size(), 1);
        QCOMPARE(outcomes.first().toObject().value("command_id"), expired.value("command_id"));
        QCOMPARE(outcomes.first().toObject().value("status"), QJsonValue("expired"));
        QVERIFY(link.sentCommands().empty());
    }

    void captureOnlyStartupReportsAlertsWithoutInstallingAutomaticRules() {
        using namespace runtime_client_fixture;
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        std::srand(1729);
        QVERIFY(writeInputs());
        CaptureDevice file;
        NetlinkFixture link;
        link.trackRules = true;
        link.firewall.configured = 0;
        const auto application = composeAdsApplication(createCapture(), link.takeManager());
        device::Reporter reporter(*application);
        application->startCapture();
        application->startMonitoring();
        QTRY_VERIFY(!reporter.queue().batch().isEmpty());
        QCOMPARE(reporter.queue().batch().first().toObject().value("type"), QJsonValue("alert"));
        QTRY_VERIFY(reporter.snapshot().value("filter").isObject());
        QVERIFY(link.dynamicRules.empty());
        QCOMPARE(reporter.queue().batch().size(), 1);
        application->stop();
    }

    void modeSwitchesCheckActualFilterAndKeepCaptureRunning() {
        using namespace runtime_client_fixture;
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeInputs());
        CaptureDevice file;
        NetlinkFixture link;
        link.firewall.configured = 0;
        const auto application = composeAdsApplication(createCapture(), link.takeManager());
        const auto boot = QUuid::createUuid().toString(QUuid::WithoutBraces);
        auto clock = std::chrono::steady_clock::now();
        device::Commands commands(*application, "lab", boot, "commands.json",
                                  {{}, {}, [&] { return clock; }});
        device::Reporter reporter(*application);
        application->startCapture();
        application->startMonitoring();
        application->synchronizePolicy(false);
        QTRY_VERIFY(application->captureStatistics().captureActive);
        QTRY_VERIFY(reporter.snapshot().value("filter").toObject().value("policy_ready").toBool());
        const auto request = [&](QString mode) {
            return QJsonObject{
                {"command_id", QUuid::createUuid().toString(QUuid::WithoutBraces)},
                {"device_id", "lab"},
                {"type", "firewall_mode"},
                {"expires_at", QDateTime::currentDateTimeUtc().addSecs(60).toString(Qt::ISODateWithMs)},
                {"parameters", QJsonObject{{"boot_id", boot}, {"mode", mode}}}};
        };
        auto trial = request("protection");
        trial["parameters"] = QJsonObject{{"boot_id", boot}, {"mode", "protection"}, {"trial", true}};
        commands.receive({trial}, {});
        QTRY_COMPARE(commands.snapshot().value("mode_guard").toObject().value("phase"),
                     QJsonValue("checking"));
        const auto trialResult = commands.results();
        QCOMPARE(trialResult.first().toObject().value("status"), QJsonValue("pending"));
        for (const auto *field : {"command_id", "reason", "detail"}) {
            auto mismatched = trialResult.first().toObject();
            mismatched[field] = "mismatched";
            commands.receive({}, {mismatched});
            QCOMPARE(commands.results(), trialResult);
            QCOMPARE(commands.snapshot().value("mode_guard").toObject().value("phase"),
                     QJsonValue("checking"));
        }
        commands.receive({}, trialResult);
        QCOMPARE(commands.results().first().toObject().value("status"), QJsonValue("applied"));
        for (const int seconds : {300, 1800}) {
            auto pause = request("monitoring");
            pause["parameters"] =
                QJsonObject{{"boot_id", boot}, {"mode", "monitoring"}, {"duration_seconds", seconds}};
            commands.receive({pause}, commands.results());
            QTRY_COMPARE(commands.snapshot().value("mode_guard").toObject().value("phase"),
                         QJsonValue("monitoring"));
            QVERIFY(!link.firewall.enabled);
            commands.receive({}, trialResult);
            clock += std::chrono::seconds(seconds - 1);
            QTest::qWait(300);
            QCOMPARE(commands.snapshot().value("mode_guard").toObject().value("phase"),
                     QJsonValue("monitoring"));
            clock += std::chrono::seconds(1);
            QTRY_COMPARE(commands.snapshot().value("mode_guard").toObject().value("phase"),
                         QJsonValue("restored"));
            QVERIFY(link.firewall.enabled);
        }
        commands.receive({request("monitoring")}, commands.results());
        QTRY_COMPARE(commands.results().first().toObject().value("status"), QJsonValue("applied"));
        trial["command_id"] = QUuid::createUuid().toString(QUuid::WithoutBraces);
        commands.receive({trial}, commands.results());
        QTRY_COMPARE(commands.snapshot().value("mode_guard").toObject().value("phase"),
                     QJsonValue("checking"));
        const auto unconfirmed = commands.results();
        QCOMPARE(unconfirmed.size(), 1);
        QCOMPARE(unconfirmed.first().toObject().value("reason"), QJsonValue("verifying_link"));
        clock += std::chrono::seconds(29);
        QTest::qWait(300);
        QCOMPARE(commands.snapshot().value("mode_guard").toObject().value("phase"), QJsonValue("checking"));
        clock += std::chrono::seconds(1);
        commands.receive({}, unconfirmed);
        QTRY_COMPARE(commands.snapshot().value("mode_guard").toObject().value("phase"),
                     QJsonValue("restored"));
        QCOMPARE(commands.results().first().toObject().value("reason"), QJsonValue("trial_rolled_back"));
        QVERIFY(!link.firewall.enabled);
        const auto protect = request("protection");
        commands.receive({protect}, commands.results());
        QTRY_COMPARE(commands.results().first().toObject().value("status"), QJsonValue("applied"));
        const auto observed = [&] { return reporter.snapshot().value("filter").toObject(); };
        QVERIFY(observed().value("configured").toBool());
        QVERIFY(observed().value("enabled").toBool());
        link.clearSentCommands();
        commands.receive({protect}, {});
        QVERIFY(link.sentCommands().isEmpty());
        commands.receive({request("monitoring")}, commands.results());
        QTRY_COMPARE(commands.results().first().toObject().value("status"), QJsonValue("applied"));
        QVERIFY(!observed().value("enabled").toBool());
        QVERIFY(application->captureStatistics().captureActive);
        commands.receive({request("stopped")}, commands.results());
        QCOMPARE(commands.results().first().toObject().value("status"), QJsonValue("rejected"));
        application->stop();
    }

    void resumedTrialRequiresLauncherConfirmationBeforeReportingApplied() {
        using namespace runtime_client_fixture;
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeInputs());
        CaptureDevice file;
        NetlinkFixture link;
        link.firewall.configured = 0;
        const auto application = composeAdsApplication(createCapture(), link.takeManager());
        const auto boot = QUuid::createUuid().toString(QUuid::WithoutBraces);
        const auto previousBoot = QUuid::createUuid().toString(QUuid::WithoutBraces);
        const auto resumeId = QUuid::createUuid().toString(QUuid::WithoutBraces);
        const auto clock = std::chrono::steady_clock::now();
        const QString stopRequest = "launcher/stop";
        device::Commands commands(*application, "lab", boot, "commands.json",
                                  {stopRequest, resumeId, [&] { return clock; }});
        device::Reporter reporter(*application);
        const QJsonObject resume{
            {"command_id", resumeId},
            {"device_id", "lab"},
            {"type", "firewall_mode"},
            {"expires_at", QDateTime::currentDateTimeUtc().addSecs(60).toString(Qt::ISODateWithMs)},
            {"parameters", QJsonObject{{"boot_id", previousBoot}, {"mode", "protection"}, {"trial", true}}}};
        commands.receive({resume}, {});
        QVERIFY(commands.results().isEmpty());

        application->startCapture();
        application->startMonitoring();
        application->synchronizePolicy(false);
        QTRY_VERIFY(application->captureStatistics().captureActive);
        QTRY_VERIFY(reporter.snapshot().value("filter").toObject().value("policy_ready").toBool());

        auto stale = resume;
        stale["command_id"] = QUuid::createUuid().toString(QUuid::WithoutBraces);
        commands.receive({stale}, {});
        const auto staleResult = commands.results();
        QCOMPARE(staleResult.size(), 1);
        QCOMPARE(staleResult.first().toObject().value("reason"), QJsonValue("stale_boot"));

        commands.receive({resume}, staleResult);
        const auto guard = [&] { return commands.snapshot().value("mode_guard").toObject(); };
        QTRY_COMPARE(guard().value("phase"), QJsonValue("checking"));
        QCOMPARE(guard().value("restore_mode"), QJsonValue("stopped"));
        const auto pending = commands.results();
        QCOMPARE(pending.size(), 1);
        QCOMPARE(pending.first().toObject().value("reason"), QJsonValue("verifying_link"));

        QFile marker(stopRequest + ".confirmed");
        commands.receive({}, pending);
        QCOMPARE(guard().value("phase"), QJsonValue("checking"));
        QVERIFY(!marker.exists());

        QVERIFY(QDir().mkdir("launcher"));
        commands.receive({}, pending);
        QVERIFY(marker.open(QIODevice::ReadOnly));
        QCOMPARE(marker.readAll(), resumeId.toUtf8());
        const auto applied = commands.results();
        QCOMPARE(applied.size(), 1);
        QCOMPARE(applied.first().toObject().value("status"), QJsonValue("applied"));
        QCOMPARE(applied.first().toObject().value("reason"), QJsonValue("link_verified"));
        QVERIFY(guard().isEmpty());
        application->stop();
    }

    void trainingCommandsExposeRecordingAndRejectEmptyTcpSamples() {
        using namespace runtime_client_fixture;
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeInputs());
        const auto application = composeAdsApplication(createCapture(), nullptr);
        device::Commands commands(*application, "lab", "6a199860-0224-4361-9562-9682b8944162",
                                  "commands.json");
        const auto send = [&](const QString &type, const QJsonObject &parameters, const QString &expected) {
            const auto id = QUuid::createUuid().toString(QUuid::WithoutBraces);
            const QJsonObject request{
                {"command_id", id},
                {"device_id", "lab"},
                {"type", type},
                {"expires_at", QDateTime::currentDateTimeUtc().addSecs(30).toString(Qt::ISODateWithMs)},
                {"parameters", parameters}};
            commands.receive({request}, {});
            const auto status = [&] {
                for (const auto &result : commands.results()) {
                    const auto outcome = result.toObject();
                    if (outcome.value("command_id") == id)
                        return outcome.value("status").toString();
                }
                return QString{};
            };
            QTRY_COMPARE(status(), expected);
        };
        const auto training = [&] { return commands.snapshot().value("training").toObject(); };
        send("tcp_start", {{"protocol", 1}}, "applied");
        QCOMPARE(training().value("tcp_recording"), QJsonValue(true));
        send("tcp_start", {{"protocol", 1}}, "rejected");
        send("tcp_stop", {{"append", true}}, "rejected");
        QCOMPARE(training().value("tcp_recording"), QJsonValue(false));
        send("som_start", {{"label", 0}}, "applied");
        QCOMPARE(training().value("som_recording"), QJsonValue(true));
        send("som_start", {{"label", 0}}, "rejected");
        send("training_cancel", {}, "applied");
        QCOMPARE(training().value("som_recording"), QJsonValue(false));
        send("som_stop", {}, "rejected");
    }

    void lostWithdrawalReplyIsReconciledAfterJournalReload_data() {
        QTest::addColumn<QString>("type");
        QTest::newRow("revoke") << QString("revoke");
        QTest::newRow("correct") << QString("correct");
    }

    void lostWithdrawalReplyIsReconciledAfterJournalReload() {
        QFETCH(QString, type);
        using namespace runtime_client_fixture;
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        std::srand(1729);
        QVERIFY(writeInputs());
        CaptureDevice file;
        NetlinkFixture link;
        link.trackRules = true;
        const auto application = composeAdsApplication(createCapture(), link.takeManager());
        device::Reporter reporter(*application);
        application->startCapture();
        application->startMonitoring();
        QTRY_COMPARE(reporter.queue().batch().size(), 3);
        const auto events = reporter.queue().batch();
        const QString boot = QUuid::createUuid().toString(QUuid::WithoutBraces);
        const QJsonObject command{
            {"command_id", QUuid::createUuid().toString(QUuid::WithoutBraces)},
            {"device_id", "lab"},
            {"type", type},
            {"expires_at", QDateTime::currentDateTimeUtc().addSecs(60).toString(Qt::ISODateWithMs)},
            {"parameters", QJsonObject{{"boot_id", boot},
                                       {type == "correct" ? "alert_id" : "rule_id",
                                        type == "correct" ? events.first().toObject().value("alert_id")
                                                          : events.last().toObject().value("rule_id")}}}};
        {
            device::Commands commands(*application, "lab", boot, "commands.json");
            link.lostReplies = 2;
            link.lookupUnreachable = true;
            commands.receive({command}, {});
            QTRY_VERIFY(!commands.results().isEmpty() &&
                        commands.results().first().toObject().value("detail") !=
                            "Local outcome has not been confirmed");
            QCOMPARE(commands.results().first().toObject().value("status"), QJsonValue("pending"));
            QVERIFY(link.dynamicRules.isEmpty());
            link.lookupUnreachable = false;
        }
        device::Commands resumed(*application, "lab", boot, "commands.json");
        const auto pending = resumed.results();
        resumed.receive({command}, {});
        QCOMPARE(resumed.results().first().toObject().value("status"), QJsonValue("pending"));
        resumed.receive({}, pending);
        QVERIFY(resumed.results().isEmpty());
        link.clearSentCommands();
        QTRY_VERIFY_WITH_TIMEOUT(!resumed.results().isEmpty(), 6500);
        const auto outcome = resumed.results().first().toObject();
        QCOMPARE(outcome.value("status"), QJsonValue("applied"));
        if (type == "correct")
            QCOMPARE(outcome.value("feedback_saved"), QJsonValue(true));
        const auto sent = link.sentCommands();
        QVERIFY(std::none_of(sent.cbegin(), sent.cend(),
                             [](const auto &item) { return item.action == DELETE_MATCHING_RULE_COMMAND; }));
        application->stop();
    }

    void commandJournalPreventsDuplicatePolicyMutationAfterRestart() {
        using namespace runtime_client_fixture;
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeInputs());
        NetlinkFixture link;
        link.trackRules = true;
        const auto application = composeAdsApplication(createCapture(), link.takeManager());
        application->startMonitoring();
        const QString commandId = "314add70-579b-44af-9a9c-fa6f6785437e";
        const QString boot = "6a199860-0224-4361-9562-9682b8944162";
        QJsonObject command;
        {
            device::Commands commands(*application, "lab", boot, "commands.json");
            application->synchronizePolicy(false);
            QTRY_VERIFY(commands.snapshot().value("policy").toObject().contains("version"));
            const auto version = commands.snapshot().value("policy").toObject().value("version");
            command = QJsonObject{
                {"command_id", commandId},
                {"device_id", "lab"},
                {"type", "policy_create"},
                {"expires_at", QDateTime::currentDateTimeUtc().addSecs(30).toString(Qt::ISODateWithMs)},
                {"parameters", QJsonObject{{"version", version},
                                           {"rule", QJsonObject{{"source", "192.0.2.18"},
                                                                {"direction", 1},
                                                                {"protocol", 0},
                                                                {"verdict", 1},
                                                                {"priority", 19}}}}}};
            commands.receive({command}, {});
            QTRY_COMPARE(commands.results().first().toObject().value("status"), QJsonValue("applied"));
            const auto policy = application->policyOperations().readSaved(false);
            QCOMPARE(policy.rules.size(), 1);
            QCOMPARE(policy.rules.first().rule.priority.value, 19);
        }
        // Simulate process loss after SQLite and Netlink committed, before the response reached the journal.
        QFile journal("commands.json");
        QVERIFY(journal.open(QIODevice::ReadOnly));
        auto persisted = QJsonDocument::fromJson(journal.readAll()).object();
        journal.close();
        auto entry = persisted.value(commandId).toObject();
        entry.insert("result", QJsonObject{{"command_id", commandId}, {"status", "pending"}});
        persisted.insert(commandId, entry);
        QVERIFY(journal.open(QIODevice::WriteOnly | QIODevice::Truncate));
        QVERIFY(journal.write(QJsonDocument(persisted).toJson()) > 0);
        journal.close();
        {
            device::Commands restarted(*application, "lab", boot, "commands.json");
            application->synchronizePolicy(false);
            QTRY_VERIFY(restarted.snapshot().value("policy").toObject().contains("version"));
            QTRY_VERIFY(!application->policyRefreshActive());
            link.clearSentCommands();
            restarted.receive({command}, {});
            QCOMPARE(restarted.results().first().toObject().value("status"), QJsonValue("applied"));
            QCOMPARE(application->policyOperations().readSaved(false).rules.size(), 1);
            auto changed = command;
            changed.insert("type", "policy_remove");
            restarted.receive({changed}, {});
            QCOMPARE(application->policyOperations().readSaved(false).rules.size(), 1);
            const auto sent = link.sentCommands();
            QVERIFY(std::none_of(sent.cbegin(), sent.cend(), [](const auto &command) {
                return command.action == REPLACE_SAVED_RULES_COMMAND;
            }));
        }
        application->stop();
    }

    void serveBrowserPolicyFixture() {
        using namespace runtime_client_fixture;
        const auto config = qEnvironmentVariable("KOHMAR_TEST_COMMAND_CONFIG");
        if (config.isEmpty())
            QSKIP("Browser policy fixture requires a TLS configuration");
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeInputs());
        CaptureDevice file;
        NetlinkFixture link;
        link.trackRules = true;
        const auto application =
            composeAdsApplication(std::make_unique<PacketReceiver>(), link.takeManager());
        QString error;
        auto connection = device::Connection::read(config, error);
        QVERIFY2(connection.has_value(), qPrintable(error));
        {
            const device::Lifecycle lifecycle{qEnvironmentVariable("KOHMAR_TEST_STOP_REQUEST"),
                                              qEnvironmentVariable("KOHMAR_TEST_RESUME_ID")};
            if (!lifecycle.resumeId.isEmpty())
                link.firewall.configured = 0;
            device::Client web(*application, *connection, "commands.json", lifecycle);
            const int queued = qEnvironmentVariableIntValue("KOHMAR_TEST_QUEUED_LINKS");
            QVERIFY(queued >= 0 && queued <= device::maxEvents + 1);
            for (int id = 1; id <= queued; ++id)
                application->automaticRuleLinked(static_cast<AlertId>(id), policy::RuleId{-1});
            // The ring fixture also produces a three-event alert. Keep a fixed input for queue boundaries.
            if (queued == 0)
                application->startCapture();
            application->startMonitoring();
            application->synchronizePolicy(true);
            web.start();
            QTRY_VERIFY_WITH_TIMEOUT(web.exchangeConfirmed(), 10000);
            QEventLoop browserSession;
            QSocketNotifier browserPipe(STDIN_FILENO, QSocketNotifier::Read);
            connect(&browserPipe, &QSocketNotifier::activated, &browserSession, &QEventLoop::quit);
            QTimer::singleShot(45000, &browserSession, &QEventLoop::quit);
            browserSession.exec();
        }
        application->stop();
    }

    void exchangesAgainAfterWebServerRestartsWithoutReleasingTheRule() {
        using namespace runtime_client_fixture;
        const auto config = qEnvironmentVariable("KOHMAR_TEST_RESTART_CONFIG");
        if (config.isEmpty())
            QSKIP("Restart scenario requires a TLS configuration");
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeInputs());
        CaptureDevice file;
        NetlinkFixture link;
        link.trackRules = true;
        const auto application = composeAdsApplication(createCapture(), link.takeManager());
        QString error;
        auto connection = device::Connection::read(config, error);
        QVERIFY2(connection.has_value(), qPrintable(error));
        {
            device::Client web(*application, *connection);
            application->startCapture();
            application->startMonitoring();
            QTRY_COMPARE(application->automaticPolicy().installedRules().size(), std::size_t(1));
            web.start();
            QTRY_VERIFY_WITH_TIMEOUT(web.exchangeConfirmed(), 12000);
            QTRY_VERIFY_WITH_TIMEOUT(!web.exchangeConfirmed(), 30000);
            QCOMPARE(application->automaticPolicy().installedRules().size(), std::size_t(1));
            QVERIFY(application->captureStatistics().captureActive);
            QTRY_VERIFY_WITH_TIMEOUT(web.exchangeConfirmed(), 80000);
            QCOMPARE(application->automaticPolicy().installedRules().size(), std::size_t(1));
        }
        application->stop();
    }

    void alertLinksToObservedAutomaticRuleWhileExchangeIsDisconnected() {
        using namespace runtime_client_fixture;
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        std::srand(1729);
        QVERIFY(writeInputs());
        CaptureDevice file;
        NetlinkFixture link;
        link.trackRules = true;
        const auto application = composeAdsApplication(createCapture(), link.takeManager());
        device::Reporter reporter(*application);
        std::unique_ptr<device::Client> web;
        const auto config = qEnvironmentVariable("KOHMAR_TEST_DEVICE_CONFIG");
        if (!config.isEmpty()) {
            QString error;
            auto connection = device::Connection::read(config, error);
            QVERIFY2(connection.has_value(), qPrintable(error));
            web = std::make_unique<device::Client>(*application, *connection);
        }

        application->startCapture();
        application->startMonitoring();
        QTRY_COMPARE(reporter.queue().batch().size(), 3);
        QCOMPARE(link.dynamicRules.size(), 1);
        const auto events = reporter.queue().batch();
        QCOMPARE(events.at(0).toObject().value("type"), QJsonValue("alert"));
        QCOMPARE(events.at(0).toObject().value("detector"), QJsonValue("pst"));
        const auto alert = events.at(0).toObject();
        QVERIFY(alert.value("features").toObject().contains("states"));
        QCOMPARE(alert.value("target").toObject().value("protocol").toInt(), 1);
        QVERIFY(reporter.snapshot().value("automatic_rules").toArray().first().toObject().contains("source"));
        QCOMPARE(events.at(1).toObject().value("type"), QJsonValue("rule_linked"));
        QCOMPARE(events.at(1).toObject().value("alert_id"), events.at(0).toObject().value("alert_id"));
        QCOMPARE(events.at(2).toObject().value("rule_id").toInt(), link.dynamicRules.first().id_rule);
        QCOMPARE(events.at(2).toObject().value("status"), QJsonValue("applied"));
        device::Commands review(*application, "lab", "boot", "review.json");
        auto confirm = [&](const QString &bootId, const QString &alertId, const QString &expected) {
            const QJsonObject command{
                {"command_id", QUuid::createUuid().toString(QUuid::WithoutBraces)},
                {"device_id", "lab"},
                {"type", "confirm_alert"},
                {"expires_at", QDateTime::currentDateTimeUtc().addSecs(60).toString(Qt::ISODateWithMs)},
                {"parameters", QJsonObject{{"boot_id", bootId}, {"alert_id", alertId}}}};
            review.receive({command}, review.results());
            QCOMPARE(review.results().size(), 1);
            QCOMPARE(review.results().first().toObject().value("status").toString(), expected);
            review.receive({command}, {});
            QCOMPARE(review.results().size(), 1);
        };
        confirm("old", alert.value("alert_id").toString(), "rejected");
        confirm("boot", "999999", "rejected");
        confirm("boot", alert.value("alert_id").toString(), "applied");
        QCOMPARE(link.dynamicRules.size(), 1);
        if (web) {
            web->start();
            QTRY_VERIFY_WITH_TIMEOUT(web->exchangeConfirmed(), 12000);
        }
        web.reset();
        application->stop();
    }
};

QTEST_GUILESS_MAIN(DeviceLinkTest)
#include "test_device_link.moc"
