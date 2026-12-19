#include "ADS/daemon/device_client.h"
#include "Capture/packet_receiver.h"
#include "netlink_fixture.h"
#include "policy_fixture.h"
#include "runtime_client_fixture.h"

#include <QDateTime>
#include <QJsonDocument>
#include <QUuid>
#include <QtTest>

namespace {
const QString boot = "6a199860-0224-4361-9562-9682b8944162";
const QString journal = "commands.json";
const QJsonObject anyInput{{"direction", 1}, {"protocol", 0}, {"verdict", 1}};

QJsonObject request(const QString &type, const QJsonObject &parameters = {}) {
    return {{"command_id", QUuid::createUuid().toString(QUuid::WithoutBraces)},
            {"device_id", "lab"},
            {"type", type},
            {"parameters", parameters},
            {"expires_at", QDateTime::currentDateTimeUtc().addSecs(60).toString(Qt::ISODateWithMs)}};
}

QJsonObject result(const device::Commands &commands, const QJsonObject &command) {
    for (const auto &item : commands.results())
        if (item.toObject().value("command_id") == command.value("command_id"))
            return item.toObject();
    return {};
}

void record(QJsonObject &entries, const QJsonObject &command, QJsonObject outcome = {}) {
    const auto id = command.value("command_id").toString();
    outcome.insert("command_id", id);
    if (!outcome.contains("status"))
        outcome.insert("status", "pending");
    entries.insert(id, QJsonObject{{"command", command}, {"result", outcome}});
}
} // namespace

class DeviceCommandsTest : public QObject {
    Q_OBJECT

    std::unique_ptr<TemporaryWorkingDirectory> directory;
    std::unique_ptr<NetlinkFixture> link;
    std::unique_ptr<AdsApplication> app;
    std::unique_ptr<device::Commands> commands;
    QJsonObject last;

    void reopen(const QString &path = journal) {
        commands = std::make_unique<device::Commands>(*app, "lab", boot, path);
    }

    QJsonObject policy() const { return commands->snapshot().value("policy").toObject(); }
    QJsonArray rows() const { return policy().value("desired").toArray(); }

    void synchronize(bool resolve = false) {
        QSignalSpy observed(app.get(), &AdsApplication::savedPolicyRefreshed);
        app->synchronizePolicy(resolve);
        QTRY_COMPARE(observed.size(), 1);
        QVERIFY(policy().contains("version"));
    }

    void send(const QString &type, QJsonObject parameters, const QString &expected) {
        const auto command = request(type, parameters);
        commands->receive({command}, commands->results());
        const auto outcome = [&] { return result(*commands, command); };
        QTRY_VERIFY(!outcome().isEmpty() && outcome().value("status") != "pending");
        last = outcome();
        QCOMPARE(last.value("status").toString(), expected);
    }

    void change(const QString &type, QJsonObject parameters, const QString &expected = "applied") {
        parameters.insert("version", policy().value("version"));
        send(type, parameters, expected);
    }

  private slots:
    void init() {
        directory = std::make_unique<TemporaryWorkingDirectory>();
        QVERIFY(directory->enter());
        QVERIFY(runtime_client_fixture::writeInputs());
        link = std::make_unique<NetlinkFixture>();
        link->trackRules = true;
        app = composeAdsApplication(std::make_unique<PacketReceiver>(), link->takeManager());
        reopen();
    }

    void cleanup() {
        commands.reset();
        app.reset();
        link.reset();
        directory.reset();
    }

    void subnetAndDisabledRuleSurviveReloadAndReordering() {
        synchronize();
        QJsonObject network{{"source", "192.0.2.0/24"}, {"direction", 1}, {"protocol", 1}, {"verdict", 0}};
        change("policy_create", {{"rule", network}});
        QTRY_COMPARE(rows().size(), 1);
        const auto first = rows().first().toObject().value("rule_id");
        network.insert("enabled", false);
        change("policy_edit", {{"rule_id", first}, {"rule", network}});
        QTRY_VERIFY(!rows().first().toObject().value("enabled").toBool(true));
        network.insert("source", "198.51.100.0/33");
        change("policy_create", {{"rule", network}}, "rejected");
        network.insert("source", "198.51.100.9");
        network.insert("enabled", true);
        change("policy_create", {{"rule", network}});
        QTRY_COMPARE(rows().size(), 2);
        const auto confirmed = policy().value("confirmed").toArray();
        QCOMPARE(confirmed.size(), 2);
        const auto second = confirmed.last().toObject().value("rule_id");
        change("policy_reorder", {{"order", QJsonArray{first, first}}}, "rejected");
        change("policy_reorder", {{"order", QJsonArray{second, first}}});
        reopen();
        synchronize();
        const auto ordered = policy().value("confirmed").toArray();
        QCOMPARE(ordered.first().toObject().value("rule_id"), second);
        QCOMPARE(ordered.last().toObject().value("source"), QJsonValue("192.0.2.0/24"));
        QCOMPARE(ordered.last().toObject().value("enabled"), QJsonValue(false));
    }

    void unreadableOrFullJournalBlocksNewMutations() {
        const auto command = request("filter", {{"enabled", true}});
        const auto available = [&] {
            return commands->snapshot().value("command_journal_available").toBool();
        };
        for (const auto &contents : {QByteArray("{"), QByteArray(4 * device::maxBodyBytes + 1, ' ')}) {
            QVERIFY(writeFile(journal, contents));
            reopen();
            QVERIFY(!available());
            commands->receive({command}, {});
            QVERIFY(commands->results().isEmpty());
            QCOMPARE(readFile(journal), contents);
        }
        for (const auto &path : {QString("."), QString("missing/journal")}) {
            reopen(path);
            commands->receive({command}, {});
            QVERIFY(!available());
            QVERIFY(commands->results().isEmpty());
        }
        QJsonObject pending;
        for (int i = 0; i < 512; ++i)
            record(pending, request("tcp_stop"));
        const auto bytes = QJsonDocument(pending).toJson();
        QVERIFY(writeFile(journal, bytes));
        reopen();
        QCOMPARE(commands->results().size(), device::maxBatch);
        commands->receive({command}, commands->results());
        QVERIFY(result(*commands, command).isEmpty());
        QCOMPARE(readFile(journal), bytes);
        QVERIFY(link->sentCommands().isEmpty());
    }

    void invalidExpiryAndRetentionPreserveUnconfirmedOperations() {
        auto stale = request("tcp_start");
        stale.insert("expires_at", "2000-01-01T00:00:00.000Z");
        auto pending = request("tcp_stop");
        pending.insert("expires_at", stale.value("expires_at"));
        QJsonObject records;
        record(records, stale, {{"status", "rejected"}});
        record(records, pending);
        QVERIFY(writeFile(journal, QJsonDocument(records).toJson()));
        reopen();
        auto malformed = request("policy_sync");
        malformed.insert("command_id", "not-a-uuid");
        auto expired = request("filter");
        expired.insert("expires_at", "invalid");
        commands->receive({malformed, expired}, {});
        QVERIFY(result(*commands, stale).isEmpty());
        QVERIFY(result(*commands, malformed).isEmpty());
        QCOMPARE(result(*commands, pending).value("status"), QJsonValue("pending"));
        QCOMPARE(result(*commands, expired).value("status"), QJsonValue("expired"));
        QVERIFY(link->sentCommands().isEmpty());
    }

    void recoveryRequiresMatchingSettingsAndObservedFilterState() {
        auto values = commands->snapshot().value("settings").toObject();
        const auto same = request("settings", values);
        values.insert("tcp_threshold", 73);
        const auto different = request("settings", values);
        const auto on = request("filter", {{"enabled", true}});
        const auto off = request("filter", {{"enabled", false}});
        QJsonObject records;
        for (const auto &item : {on, off, same, different})
            record(records, item);
        QVERIFY(writeFile(journal, QJsonDocument(records).toJson()));
        reopen();
        commands->receive({}, {});
        QCOMPARE(result(*commands, same).value("status"), QJsonValue("applied"));
        QCOMPARE(result(*commands, different).value("status"), QJsonValue("pending"));
        QCOMPARE(result(*commands, on).value("status"), QJsonValue("pending"));
        link->firewall.enabled = true;
        QSignalSpy observed(app.get(), &AdsApplication::firewallUpdated);
        app->refreshFirewallStatus();
        QTRY_COMPARE(observed.size(), 1);
        commands->receive({}, {});
        QCOMPARE(result(*commands, on).value("status"), QJsonValue("applied"));
        QCOMPARE(result(*commands, off).value("status"), QJsonValue("pending"));
    }

    void onlyObservedChangesAreConfirmedAfterLosingPolicyResults() {
        ads_test::rotatingAddresses = {QHostAddress("192.0.2.7")};
        ads_test::secondHostAddresses = {QHostAddress("198.51.100.9")};
        synchronize();
        auto names = anyInput;
        names.insert("source", "rotating.test");
        names.insert("destination", "second.test");
        change("policy_create", {{"rule", names}});
        QCOMPARE(rows().size(), 1);
        const auto id = rows().first().toObject().value("rule_id");
        auto other = names;
        other.insert("destination", "other.test");
        auto wrongPriority = names;
        wrongPriority.insert("priority", 200);
        const QList<QJsonObject> applied{request("policy_edit", {{"rule_id", id}, {"rule", names}}),
                                         request("policy_remove", {{"rule_id", 999}}),
                                         request("policy_remove", {{"inactive", other}})};
        const QList<QJsonObject> pending{
            request("policy_edit", {{"rule_id", 998}, {"rule", names}}),
            request("policy_create", {{"rule", names}, {"version", policy().value("version")}}),
            request("policy_create", {{"rule", other}}),
            request("policy_create", {{"rule", wrongPriority}}),
            request("policy_create", {{"rule", anyInput}}),
            request("policy_create", {}),
            request("policy_remove", {{"rule_id", id}}),
            request("policy_remove")};
        QJsonObject records;
        for (const auto &item : applied + pending)
            record(records, item);
        const auto matching = request("policy_create");
        record(records, matching, {{"desired_hash", policy().value("confirmed_version")}});
        const auto mismatch = request("policy_create", {{"rule", names}});
        record(records, mismatch, {{"desired_hash", "different"}});
        QVERIFY(writeFile(journal, QJsonDocument(records).toJson()));
        reopen();
        commands->receive({}, {});
        QCOMPARE(result(*commands, applied.first()).value("status"), QJsonValue("pending"));
        synchronize();
        commands->receive({}, {});
        for (const auto &item : applied)
            QCOMPARE(result(*commands, item).value("status"), QJsonValue("applied"));
        for (const auto &item : pending)
            QCOMPARE(result(*commands, item).value("status"), QJsonValue("pending"));
        QCOMPARE(result(*commands, matching).value("status"), QJsonValue("applied"));
        QCOMPARE(result(*commands, mismatch).value("status"), QJsonValue("pending"));
    }

    void failedOrUnrelatedObservationsCannotCompleteAWrongWithdrawal() {
        const QJsonObject withdrawal{{"boot_id", boot}, {"rule_id", -1}};
        auto foreign = request("revoke", withdrawal);
        foreign.insert("device_id", "other");
        const auto valid = request("revoke", withdrawal);
        const QList<QJsonObject> unknown{foreign, request("settings"), request("correct", withdrawal),
                                         request("revoke", {{"rule_id", -1}}), request("revoke")};
        QJsonObject records;
        for (const auto &item : unknown)
            record(records, item);
        record(records, valid);
        QVERIFY(writeFile(journal, QJsonDocument(records).toJson()));
        reopen();
        link->dynamicListUnreachable = true;
        QVERIFY(!app->initializePolicy().automaticLoaded);
        QCOMPARE(result(*commands, valid).value("status"), QJsonValue("pending"));
        link->dynamicListUnreachable = false;
        QVERIFY(app->initializePolicy().automaticLoaded);
        QCOMPARE(result(*commands, valid).value("status"), QJsonValue("applied"));
        for (const auto &item : unknown)
            QCOMPARE(result(*commands, item).value("status"), QJsonValue("pending"));
    }

    void connectionRejectsUnsafeEndpointsBeforeReadingCredentials() {
        const QString path = "device.json";
        QString error;
        QVERIFY(!device::Connection::read(path, error));
        QVERIFY(writeFile(path, QByteArray(16385, 'x')));
        QVERIFY(!device::Connection::read(path, error));
        QVERIFY(error.contains("16 KiB"));
        for (const char *url :
             {"https://[", "http://host/device/v1/exchange", "https:///device/v1/exchange",
              "https://guest@host/device/v1/exchange", "https://host/wrong",
              "https://host/device/v1/exchange#fragment", "https://host/device/v1/exchange?a=1"}) {
            const QJsonObject config{{"device_id", "lab"}, {"endpoint", url}};
            QVERIFY(writeFile(path, QJsonDocument(config).toJson()));
            QVERIFY(!device::Connection::read(path, error));
            QVERIFY2(error.contains("HTTPS"), url);
        }
        QJsonObject config{{"device_id", "not an ID"}, {"endpoint", "https://host/device/v1/exchange"}};
        QVERIFY(writeFile(path, QJsonDocument(config).toJson()));
        QVERIFY(!device::Connection::read(path, error));
        QVERIFY(error.contains("device_id"));
        config.insert("device_id", "lab");
        QVERIFY(writeFile(path, QJsonDocument(config).toJson()));
        QVERIFY(!device::Connection::read(path, error));
        QVERIFY(error.contains("certificate"));
    }

    void invalidRuleFieldsNeverReachSavedPolicy() {
        send("policy_create", {{"rule", anyInput}}, "rejected");
        synchronize();
        send("policy_create", {{"version", "stale"}, {"rule", anyInput}}, "rejected");
        const QList<QJsonObject> invalid{{{"direction", 0}},
                                         {{"protocol", -1}},
                                         {{"protocol", 4}},
                                         {{"verdict", -1}},
                                         {{"verdict", 2}},
                                         {{"priority", -1}},
                                         {{"source_port", -1}},
                                         {{"destination_port", 65536}},
                                         {{"protocol", 3}, {"source_port", 0}},
                                         {{"source", "-"}},
                                         {{"destination", "-"}},
                                         {{"source", QString(254, 'a')}},
                                         {{"source", true}},
                                         {{"destination", 123}}};
        const auto version = policy().value("version");
        for (const auto &patch : invalid) {
            auto rule = anyInput;
            for (auto it = patch.begin(); it != patch.end(); ++it)
                rule.insert(it.key(), it.value());
            change("policy_create", {{"rule", rule}}, "rejected");
            QCOMPARE(policy().value("version"), version);
        }
        change("policy_edit", {{"rule_id", 0}, {"rule", anyInput}}, "rejected");
        change("policy_edit", {{"rule_id", 2}}, "rejected");
        change("policy_remove", {{"rule_id", 0}}, "rejected");
        change("policy_remove", {{"inactive", anyInput}}, "rejected");
        change("policy_unknown", {}, "rejected");
        QVERIFY(app->policyOperations().readSaved(false).rules.isEmpty());
    }

    void editsUseCurrentVersionAndReadBackPriorityCoverageAndPorts() {
        synchronize();
        change("policy_create", {{"rule", anyInput}});
        const auto firstId = rows().first().toObject().value("rule_id");
        change("policy_create", {{"rule", anyInput}}, "rejected");
        QJsonObject exact{{"direction", 1},
                          {"protocol", 1},
                          {"verdict", 0},
                          {"source", "192.0.2.8"},
                          {"destination", "198.51.100.15"},
                          {"source_port", 0},
                          {"destination_port", 65535},
                          {"priority", 10}};
        change("policy_create", {{"rule", exact}});
        QTRY_COMPARE(policy().value("confirmed").toArray().last().toObject().value("covered_by"), firstId);
        const auto id = rows().first().toObject().value("rule_id");
        QCOMPARE(rows().first().toObject().value("source_port"), QJsonValue(0));
        QCOMPARE(rows().first().toObject().value("destination_port"), QJsonValue(65535));
        exact.insert("direction", 2);
        change("policy_edit", {{"rule_id", id}, {"rule", exact}});
        QTRY_VERIFY(!policy().value("confirmed").toArray().last().toObject().contains("covered_by"));
        QCOMPARE(rows().first().toObject().value("direction"), QJsonValue(2));
        for (const char *key : {"source", "destination", "source_port", "destination_port", "priority"})
            exact.insert(key, QJsonValue::Null);
        change("policy_edit", {{"rule_id", id}, {"rule", exact}});
        QCOMPARE(rows().size(), 2);
        change("policy_remove", {{"rule_id", firstId}});
        QCOMPARE(rows().size(), 1);
        QCOMPARE(rows().first().toObject().value("rule_id"), id);
        change("policy_remove", {{"rule_id", id}});
        QVERIFY(rows().isEmpty());
        QVERIFY(link->savedRules.isEmpty());
    }

    void dnsEditRetainsOnlyTheSelectedPairAndInactiveSelectorCanBeRemoved() {
        ads_test::rotatingAddresses = {QHostAddress("192.0.2.7")};
        ads_test::secondHostAddresses = {QHostAddress("198.51.100.9")};
        synchronize();
        auto rule = anyInput;
        rule.insert("source", "rotating.test");
        rule.insert("destination", "second.test");
        change("policy_create", {{"rule", rule}});
        QCOMPARE(rows().size(), 1);
        const auto id = rows().first().toObject().value("rule_id");
        for (const char *name : {"source", "destination"}) {
            auto changed = rule;
            changed.insert(name, "unresolved.test");
            change("policy_edit", {{"rule_id", id}, {"rule", changed}}, "rejected");
        }
        rule.insert("source", "ROTATING.test");
        change("policy_edit", {{"rule_id", id}, {"rule", rule}});
        QCOMPARE(rows().first().toObject().value("source"), QJsonValue("192.0.2.7"));
        ads_test::rotatingAddresses.clear();
        synchronize(true);
        const auto inactive = policy().value("inactive_dns").toArray();
        QCOMPARE(inactive.size(), 1);
        change("policy_remove", {{"inactive", inactive.first()}});
        QVERIFY(policy().value("inactive_dns").toArray().isEmpty());
        ads_test::rotatingAddresses = {QHostAddress("192.0.2.7")};
        synchronize(true);
        QVERIFY(rows().isEmpty());
    }

    void synchronizationRefusesConcurrentWritesAndConfirmsByReadBack() {
        const auto sync = request("policy_sync");
        commands->receive({sync}, {});
        QCOMPARE(result(*commands, sync).value("status"), QJsonValue("pending"));
        const auto duplicate = request("policy_sync");
        commands->receive({duplicate}, {});
        QCOMPARE(result(*commands, duplicate).value("status"), QJsonValue("rejected"));
        QTRY_VERIFY(!app->policyRefreshActive());
        commands->receive({}, {});
        QCOMPARE(result(*commands, sync).value("status"), QJsonValue("applied"));
        app->synchronizePolicy(false);
        change("policy_create", {{"rule", anyInput}}, "rejected");
        QTRY_VERIFY(!app->policyRefreshActive());
        QVERIFY(rows().isEmpty());
    }

    void staleStopAndStopDuringTrainingNeverReachLauncher() {
        commands =
            std::make_unique<device::Commands>(*app, "lab", boot, journal, device::Lifecycle{"stop", {}});
        send("firewall_mode", {{"mode", "stopped"}, {"boot_id", "older"}}, "rejected");
        QCOMPARE(last.value("reason"), QJsonValue("stale_boot"));
        QVERIFY(!QFile::exists("stop"));
        send("tcp_start", {{"protocol", 1}}, "applied");
        send("firewall_mode", {{"mode", "stopped"}, {"boot_id", boot}}, "rejected");
        QCOMPARE(last.value("reason"), QJsonValue("training_active"));
        QVERIFY(!QFile::exists("stop"));
        send("training_cancel", {}, "applied");
    }

    void filteringValidatesTypeAndReflectsObservedKernelState() {
        send("filter", {{"enabled", 1}}, "rejected");
        send("filter", {{"enabled", true}}, "applied");
        QVERIFY(link->firewall.enabled);
        link->acknowledgement = false;
        send("filter", {{"enabled", false}}, "rejected");
        QVERIFY(link->firewall.enabled);
        link->acknowledgement = true;
        send("filter", {{"enabled", false}}, "applied");
        QVERIFY(!link->firewall.enabled);
        app->stop();
        send("filter", {{"enabled", true}}, "rejected");
    }

    void settingsAndSomAreValidatedAndUpdatedInTheRunningApplication() {
        auto settings = commands->snapshot().value("settings").toObject();
        send("settings", {}, "rejected");
        send("settings", {{"tcp_rules", true}}, "rejected");
        settings.insert("tcp_threshold", 101);
        send("settings", settings, "rejected");
        settings.insert("tcp_threshold", 45);
        send("settings", settings, "applied");
        QCOMPARE(app->settings().values().tcpThreshold, 45);
        send("som_cell", {{"row", -1}, {"column", 0}}, "rejected");
        send("som_cell", {{"row", 0}, {"column", 0}}, "applied");
        QCOMPARE(last.value("weights").toArray().size(), 8);
        QCOMPARE(last.value("version"), commands->snapshot().value("som").toObject().value("version"));
        QVERIFY(!app->settings().apply(app->settings().values(), [](const auto &) {}));
        send("settings", settings, "rejected");
        QTRY_VERIFY(!app->settings().applying());
        app->stop();
        send("settings", settings, "rejected");
    }

    void correctionAndTrainingRejectInvalidOrObsoleteIdentifiers() {
        send("correct", {{"boot_id", "old"}}, "rejected");
        for (const char *id : {"invalid", "0", "12"})
            send("correct", {{"boot_id", boot}, {"alert_id", id}}, "rejected");
        send("revoke", {{"boot_id", boot}, {"rule_id", -1}}, "rejected");
        send("tcp_start", {{"protocol", 0}}, "rejected");
        send("tcp_start", {{"protocol", 8}}, "rejected");
        send("tcp_stop", {}, "rejected");
        send("som_start", {{"label", -1}}, "rejected");
        send("som_start", {{"label", 1}}, "applied");
        send("som_stop", {}, "rejected");
        send("unknown", {}, "rejected");
    }
};

QTEST_GUILESS_MAIN(DeviceCommandsTest)
#include "test_device_commands.moc"
