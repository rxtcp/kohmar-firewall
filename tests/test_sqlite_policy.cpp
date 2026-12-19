#include "Policy/adapters/sqlite/dbmanager.h"
#include "Policy/adapters/dns/policy_name_resolver.h"
#include "netlink_fixture.h"
#include "policy_fixture.h"
#include "temporary_files.h"

#include <QtTest>
#include <QtEndian>
#include <algorithm>
#include <limits>

using namespace ads_test;

class SqlitePolicyTest : public QObject {
    Q_OBJECT

  private slots:
    void fractionalRuleSequenceRejectsWriteAndKeepsDatabaseIntact() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        const QString path = "db_firewall.sqlite";
        QVERIFY(DbManager::initializePolicy(path));
        QVERIFY(executeSql(path, {"UPDATE rule_sequence SET next_id=1.75"}));
        const auto before = readFile(path);
        auto rule = exampleRule();
        const auto failed = DbManager::commitChange(DbManager::Change::Add, {rule}, false);
        QVERIFY(std::holds_alternative<policy::RuleChangeError>(failed));
        QCOMPARE(readFile(path), before);
        QVERIFY(readPolicyRows(nullptr, false).isEmpty());

        QVERIFY(executeSql(path, {"UPDATE rule_sequence SET next_id=1"}));
        QVERIFY(insertRule(rule));
        QCOMPARE(rule.id_rule, 1);
    }

    void ruleSequenceAllocatesLastIdentifierThenRejectsExhaustion() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        const QString path = "db_firewall.sqlite";
        QVERIFY(DbManager::initializePolicy(path));
        const auto limit = std::numeric_limits<int>::max();
        QVERIFY(executeSql(path, {"UPDATE rule_sequence SET next_id=" + QString::number(limit)}));
        auto last = exampleRule();
        QVERIFY(insertRule(last));
        QCOMPARE(last.id_rule, limit);
        const auto before = readFile(path);
        auto extra = exampleRule();
        extra.port_dest = 443;
        QVERIFY(!insertRule(extra));
        QCOMPARE(readFile(path), before);
        const auto rows = readPolicyRows(nullptr, false);
        QCOMPARE(rows.size(), 1);
        QCOMPARE(rows.front().id_rule, limit);
    }

    void firstWritableOpenMigratesAnUnversionedDatabaseAndReopensWithoutChanges() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter("ADS"));
        QVERIFY(copyDatabaseFixture());
        const QString path = "../Common/db_firewall.sqlite";
        const auto initial = readFile(path);
        QVERIFY(initial.size() >= 64);
        QCOMPARE(qFromBigEndian<quint32>(initial.constData() + 60), 0u);
        QList<SqliteRuleRow> boot;
        QVERIFY(readBootRows(path, boot, true));
        QCOMPARE(readFile(path), initial);
        auto rule = exampleRule();
        rule.port_src = 0;
        QVERIFY(insertRule(rule));
        const auto migrated = readFile(path);
        QCOMPARE(qFromBigEndian<quint32>(migrated.constData() + 60), 2u);
        const auto reopened = readPolicyRows(nullptr, false);
        QCOMPARE(reopened.size(), 1);
        QCOMPARE(reopened.first().id_rule, rule.id_rule);
        QCOMPARE(reopened.first().port_src, 0);
        QCOMPARE(readFile(path), migrated);
    }

    void versionOneRulesStayEnabledWhenMigratedAndReopened() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        const QString path = "db_firewall.sqlite";
        QVERIFY(DbManager::initializePolicy(path));
        QVERIFY(executeSql(path, {"ALTER TABLE rule DROP COLUMN enabled",
                                  "INSERT INTO rule VALUES(1,1,'192.0.2.1','-',-1,443,1,1,'-','-',7)",
                                  "PRAGMA user_version=1"}));
        const auto initial = readFile(path);
        QList<SqliteRuleRow> rows;
        QVERIFY(readBootRows(path, rows, true));
        QCOMPARE(rows.size(), 1);
        QVERIFY(rows.first().enabled);
        QCOMPARE(readFile(path), initial);
        QVERIFY(DbManager::initializePolicy(path));
        QVERIFY(DbManager::initializePolicy(path));
        const auto reopened = readPolicyRows(nullptr, false);
        QCOMPARE(reopened.size(), 1);
        QVERIFY(reopened.first().enabled);
        QCOMPARE(reopened.first().priority, 7);
    }

    void migrationFailureRollsBackAlteredTablesAndSchemaVersion() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        const QString path = "db_firewall.sqlite";
        QVERIFY(executeSql(path, {
                                     "CREATE TABLE rule (id_rule INTEGER PRIMARY KEY, in_out INTEGER, "
                                     "ip_src TEXT, ip_dest TEXT, port_src INTEGER, port_dest INTEGER, "
                                     "proto INTEGER, action INTEGER, dest_name TEXT, src_name TEXT)",
                                     "INSERT INTO rule VALUES (1,1,'-','-',-1,0,1,1,'-','-')",
                                     "CREATE TABLE rule_sequence (bad INTEGER)",
                                 }));
        const auto initial = readFile(path);
        bool success = true;
        readPolicyRows(&success, false);
        QVERIFY(!success);
        QCOMPARE(readFile(path), initial);
        QVERIFY(executeSql(path, {"DROP TABLE rule_sequence"}));
        const auto migrated = readPolicyRows(&success, false);
        QVERIFY(success);
        QCOMPARE(migrated.size(), 1);
        QCOMPARE(migrated.front().port_dest, 0);
    }

    void databaseRoundTripsRulesInDescendingIdOrder() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter("ADS"));
        QVERIFY(copyDatabaseFixture());
        auto shipped = readPolicyRows();
        QVERIFY(shipped.isEmpty());

        SqliteRuleRow first = exampleRule();
        SqliteRuleRow second = exampleRule();
        second.ip_src = "198.51.100.44";
        second.host_name_src = "192.0.2.90";
        insertRule(first);
        insertRule(second);
        QVERIFY(first.id_rule > 0);
        QVERIFY(second.id_rule > first.id_rule);

        first.proto = 2;
        first.port_src = 53;
        first.in_out = 2;
        first.action = _ACCEPT;
        modifyRule(first);
        auto result = readPolicyRows();
        QVERIFY(result.size() >= 2);
        QVERIFY(result.at(0).id_rule > second.id_rule);
        QCOMPARE(result.at(0).priority, second.priority);
        QCOMPARE(result.at(0).ip_src, QString("192.0.2.90"));
        QCOMPARE(result.at(1).id_rule, first.id_rule);
        QCOMPARE(result.at(1).ip_src, first.ip_src);
        QCOMPARE(result.at(1).ip_dest, QString("-"));
        QCOMPARE(result.at(1).in_out, 2u);
        QCOMPARE(result.at(1).port_src, 53);
        QCOMPARE(result.at(1).port_dest, -1);
        QCOMPARE(result.at(1).proto, 2u);
        QCOMPARE(result.at(1).action, unsigned(_ACCEPT));
        const int resolvedId = result.at(0).id_rule;

        QVERIFY(eraseRule(resolvedId));
        result = readPolicyRows();
        QCOMPARE(result.first().id_rule, first.id_rule);
    }

    void localDatabaseTakesPrecedenceAndDeletedRuleIdsAreNeverReused() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter("ADS"));
        QVERIFY(copyDatabaseFixture());
        QVERIFY(QFile::copy("../Common/db_firewall.sqlite", "db_firewall.sqlite"));
        SqliteRuleRow first = exampleRule();
        QVERIFY(insertRule(first));
        QList<SqliteRuleRow> local, legacy;
        QVERIFY(readBootRows("db_firewall.sqlite", local));
        QVERIFY(readBootRows("../Common/db_firewall.sqlite", legacy));
        QCOMPARE(local.size(), 1);
        QVERIFY(legacy.isEmpty());
        QVERIFY(eraseRule(first.id_rule));
        SqliteRuleRow second = exampleRule();
        QVERIFY(insertRule(second));
        QVERIFY(second.id_rule > first.id_rule);
        QVERIFY(!eraseRule(first.id_rule));
    }

    void databaseExpandsHostsAndFallsBackToStoredAddresses_data() {
        const QString source = "source.test", destination = "destination.test";
        const QString unresolved = "temporary.test", unset = "-";
        const QStringList both{"192.0.2.90 / 198.51.100.90", "192.0.2.90 / 198.51.100.91",
                               "192.0.2.91 / 198.51.100.90", "192.0.2.91 / 198.51.100.91"};
        const QStringList onlySource{"192.0.2.90 / 198.51.100.10", "192.0.2.91 / 198.51.100.10"};
        const QStringList onlyDestination{"192.0.2.10 / 198.51.100.90", "192.0.2.10 / 198.51.100.91"};
        const QStringList stored{"192.0.2.10 / 198.51.100.10"};

        QTest::addColumn<QString>("sourceName");
        QTest::addColumn<QString>("destinationName");
        QTest::addColumn<QStringList>("expected");
        QTest::newRow("both-resolve") << source << destination << both;
        QTest::newRow("source-unresolved") << unresolved << destination << onlyDestination;
        QTest::newRow("destination-unresolved") << source << unresolved << onlySource;
        QTest::newRow("both-unresolved") << unresolved << unresolved << stored;
        QTest::newRow("source-only-resolves") << source << unset << onlySource;
        QTest::newRow("source-only-unresolved") << unresolved << unset << stored;
        QTest::newRow("destination-only-resolves") << unset << destination << onlyDestination;
        QTest::newRow("destination-only-unresolved") << unset << unresolved << stored;
    }

    void databaseExpandsHostsAndFallsBackToStoredAddresses() {
        QFETCH(QString, sourceName);
        QFETCH(QString, destinationName);
        QFETCH(QStringList, expected);
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter("ADS"));
        QVERIFY(copyDatabaseFixture());

        SqliteRuleRow saved = exampleRule();
        saved.ip_src = "192.0.2.10";
        saved.ip_dest = "198.51.100.10";
        saved.host_name_src = sourceName;
        saved.host_name_dest = destinationName;
        insertRule(saved);
        QVERIFY(saved.id_rule > 0);

        QMap<QString, int> endpoints;
        auto reloaded = readPolicyRows();
        for (const SqliteRuleRow &rule : reloaded) {
            if (rule.host_name_src != sourceName || rule.host_name_dest != destinationName)
                continue;
            QCOMPARE(rule.host_name_src, sourceName);
            QCOMPARE(rule.host_name_dest, destinationName);
            QCOMPARE(rule.proto, saved.proto);
            QCOMPARE(rule.action, saved.action);
            QCOMPARE(rule.priority, saved.priority);
            endpoints.insert(rule.ip_src + " / " + rule.ip_dest, rule.id_rule);
        }
        QCOMPARE(endpoints.keys(), expected);
        QSet<int> ids;
        for (auto id : endpoints)
            ids.insert(id);
        QCOMPARE(ids.size(), expected.size());
        const auto originalEndpoint = saved.ip_src + " / " + saved.ip_dest;
        QCOMPARE(ids.contains(saved.id_rule), endpoints.contains(originalEndpoint));
        reloaded = readPolicyRows();
        for (auto &r : reloaded)
            if (r.host_name_src == sourceName && r.host_name_dest == destinationName)
                QCOMPARE(endpoints.value(r.ip_src + " / " + r.ip_dest), r.id_rule);
    }

    void bootPolicyResolvesSelectorsFromTheCurrentDnsAnswerWithoutUpdatingSqlite() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        SqliteRuleRow named = exampleRule();
        named.host_name_src = "rotating.test";
        rotatingAddresses = {QHostAddress(named.ip_src)};
        QVERIFY(insertRule(named));
        const auto before = readFile("db_firewall.sqlite");
        rotatingAddresses = {QHostAddress("192.0.2.21")};
        QList<SqliteRuleRow> loaded;
        QVERIFY(readBootRows("db_firewall.sqlite", loaded, true));
        QCOMPARE(loaded.size(), 1);
        QCOMPARE(loaded.first().ip_src, QString("192.0.2.21"));
        QCOMPARE(loaded.first().priority, named.priority);
        QVERIFY(loaded.first().id_rule > named.id_rule);
        QCOMPARE(readFile("db_firewall.sqlite"), before);
    }

    void historicCaseVariantsShareTheDnsSelectorWithoutLosingExclusions() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        SqliteRuleRow saved = exampleRule();
        saved.host_name_src = "rotating.test";
        QVERIFY(insertRule(saved));
        QVERIFY(eraseRule(saved.id_rule));
        QVERIFY(executeSql(
            "db_firewall.sqlite",
            {"UPDATE dns_group SET group_key=replace(group_key,'rotating.test','ROTATING.TEST')",
             "UPDATE dns_exclusion SET group_key=replace(group_key,'rotating.test','ROTATING.TEST')"}));
        rotatingAddresses = {QHostAddress(saved.ip_src), QHostAddress("192.0.2.35")};
        bool ok = false;
        auto rows = readPolicyRows(&ok);
        QVERIFY(ok);
        QCOMPARE(rows.size(), 1);
        QCOMPARE(rows.first().ip_src, QString("192.0.2.35"));
        QCOMPARE(rows.first().priority, saved.priority);
    }

    void bootPolicyLoadsLegacyRowsWithoutChangingTheDatabase() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        const QString file = "db_firewall.sqlite";
        QVERIFY(executeSql(
            file,
            {
                "CREATE TABLE rule (id_rule INTEGER PRIMARY KEY, in_out INTEGER, ip_src TEXT, ip_dest TEXT, "
                "port_src INTEGER, port_dest INTEGER, proto INTEGER, action INTEGER, dest_name TEXT, "
                "src_name TEXT)",
                "INSERT INTO rule VALUES (2,1,'192.0.2.12','-',-1,80,1,0,'-','legacy.test')",
                "INSERT INTO rule VALUES (4,1,'-','-',-1,80,1,1,'-','-')",
                "INSERT INTO rule VALUES (6,1,'192.0.2.13','-',-1,80,1,0,'-','legacy.test')",
            }));
        const auto before = readFile(file);
        QList<SqliteRuleRow> rules;
        QVERIFY(readBootRows(file, rules));
        QCOMPARE(rules.size(), 3);
        QCOMPARE(readFile(file), before);
        NetlinkFixture link;
        QCOMPARE(link.manager().publishSavedPolicy(*makeSavedPolicy(rules)),
                 NetLinkManager::PolicyResult::Applied);
        QCOMPARE(link.savedRules.at(0).id_rule, 2);
        QCOMPARE(link.savedRules.at(1).id_rule, 6);
        QCOMPARE(link.savedRules.at(2).id_rule, 4);
        QVERIFY(!readBootRows("missing.sqlite", rules));
        QVERIFY(!QFileInfo::exists("missing.sqlite"));
        bool ok = false;
        auto migrated = readPolicyRows(&ok, false, false);
        const auto migratedCount = migrated.size();
        QVERIFY(ok);
        QCOMPARE(migratedCount, 3);
    }

    void damagedDnsSelectorDoesNotBecomeAnInactiveRule_data() {
        QTest::addColumn<QString>("key");
        QTest::addColumn<QString>("priority");
        const QJsonArray fields{"hostname.test", "", "-", "-", 1, -1, 80, 1, 0};
        const auto json = [](const QJsonArray &value) {
            return QString::fromUtf8(QJsonDocument(value).toJson(QJsonDocument::Compact));
        };
        const auto badField = [&](const char *name, int index, const QJsonValue &value) {
            auto invalid = fields;
            invalid[index] = value;
            QTest::newRow(name) << json(invalid) << QString("1");
        };
        badField("zero-direction", 4, 0);
        badField("unknown-direction", 4, 3);
        badField("negative-source-port", 5, -2);
        badField("excessive-source-port", 5, 65536);
        badField("negative-destination-port", 6, -2);
        badField("excessive-destination-port", 6, 65536);
        badField("invalid-protocol", 7, -1);
        badField("unknown-protocol", 7, 4);
        badField("invalid-verdict", 8, -1);
        badField("unknown-verdict", 8, 2);
        badField("icmp-with-port", 7, 3);
        badField("missing-names", 0, "-");
        badField("invalid-destination", 3, "2001:db8::1");
        QTest::newRow("invalid-json") << QString("[]") << QString("1");
        QTest::newRow("negative-priority") << json(fields) << QString("-1");
        QTest::newRow("noninteger-priority") << json(fields) << QString("'invalid'");
        QTest::newRow("excessive-priority") << json(fields) << QString("2147483648");
    }

    void damagedDnsSelectorDoesNotBecomeAnInactiveRule() {
        QFETCH(QString, key);
        QFETCH(QString, priority);
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        SqliteRuleRow existing = exampleRule();
        QVERIFY(insertRule(existing));
        QVERIFY(executeSql("db_firewall.sqlite",
                           {QString("INSERT INTO dns_group VALUES ('%1',%2)").arg(key, priority)}));
        const auto before = readFile("db_firewall.sqlite");
        bool ok = true;
        auto loaded = readPolicyRows(&ok, false, true);
        const auto count = loaded.size();
        QVERIFY(!ok);
        QCOMPARE(count, 0);
        QCOMPARE(readFile("db_firewall.sqlite"), before);
    }

    void legacyUnresolvedSelectorGetsOnePriorityBeforeItAcquiresAddresses() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        SqliteRuleRow earlier = exampleRule();
        QVERIFY(insertRule(earlier));
        QVERIFY(executeSql(
            "db_firewall.sqlite",
            {
                "PRAGMA user_version=0",
                "DROP TABLE dns_group",
                "CREATE TABLE dns_group (group_key TEXT PRIMARY KEY)",
                "INSERT INTO dns_group VALUES ('[\"rotating.test\",\"\",\"-\",\"-\",1,80,-1,1,0]')",
            }));
        const auto read = [](bool refresh) { return readPolicyRows(nullptr, refresh, true); };
        const auto unresolved = read(false);
        QCOMPARE(unresolved.size(), 2);
        QCOMPARE(unresolved.last().id_rule, 0);
        const auto priority = unresolved.last().priority;
        QVERIFY(priority > earlier.priority);
        SqliteRuleRow later = exampleRule();
        later.action = _ACCEPT;
        later.ip_src = "-";
        QVERIFY(insertRule(later));
        rotatingAddresses = {QHostAddress("192.0.2.15"), QHostAddress("192.0.2.16")};
        const auto resolved = read(true);
        QCOMPARE(resolved.size(), 4);
        QCOMPARE(resolved.at(0).priority, priority);
        QCOMPARE(resolved.at(1).priority, priority);
        QVERIFY(later.priority > priority);
    }

    void dnsRuleRecoversAfterARefreshWithOnlyExcludedAddresses() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter("ADS"));
        QVERIFY(copyDatabaseFixture());
        SqliteRuleRow first = exampleRule(), second = first;
        first.host_name_src = second.host_name_src = "rotating.test";
        first.ip_src = "192.0.2.10";
        second.ip_src = "192.0.2.11";
        rotatingAddresses = {QHostAddress(first.ip_src), QHostAddress(second.ip_src)};
        QVERIFY(insertRules({first, second}));
        QVERIFY(eraseRule(first.id_rule));
        const auto dnsSources = [&] {
            auto rows = readPolicyRows();
            QStringList result;
            for (const auto &row : rows)
                if (row.host_name_src == first.host_name_src)
                    result.append(row.ip_src);
            return result;
        };
        rotatingAddresses = {QHostAddress(first.ip_src)};
        QVERIFY(dnsSources().isEmpty());
        rotatingAddresses.clear();
        QVERIFY(dnsSources().isEmpty());
        rotatingAddresses = {QHostAddress(first.ip_src), QHostAddress("192.0.2.40")};
        QCOMPARE(dnsSources(), QStringList{"192.0.2.40"});
    }

    void excludingTheLastAddressKeepsTheDnsSelectorAndItsPriority() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        SqliteRuleRow saved = exampleRule();
        saved.host_name_src = "rotating.test";
        rotatingAddresses = {QHostAddress(saved.ip_src)};
        QVERIFY(insertRule(saved));
        QVERIFY(eraseRule(saved.id_rule));
        bool ok = false;
        auto read = [&](bool inactive) { return readPolicyRows(&ok, true, inactive); };
        const auto inactive = read(true);
        QVERIFY(ok);
        QCOMPARE(inactive.size(), 1);
        QCOMPARE(inactive.first().id_rule, 0);
        QCOMPARE(inactive.first().priority, saved.priority);

        rotatingAddresses.append(QHostAddress("192.0.2.40"));
        const auto active = read(false);
        QVERIFY(ok);
        QCOMPARE(active.size(), 1);
        QCOMPARE(active.first().ip_src, QString("192.0.2.40"));
        QCOMPARE(active.first().priority, saved.priority);
        QVERIFY(active.first().id_rule > saved.id_rule);
    }

    void dnsRefreshDoesNotRestoreASelectorRemovedDuringLookup() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        SqliteRuleRow saved = exampleRule();
        saved.host_name_src = "rotating.test";
        QVERIFY(insertRule(saved));
        QVERIFY(eraseRule(saved.id_rule));
        const auto inactive = readPolicyRows(nullptr, false, true);
        QCOMPARE(inactive.size(), 1);
        QCOMPARE(inactive.first().id_rule, 0);

        QStringList queried;
        bool removed = false;
        const auto refreshed = DbManager::readSavedPolicy(
            [&](const QStringList &names) -> PolicyNameResolver::Answers {
                queried = names;
                removed = std::holds_alternative<DbManager::CommittedChange>(
                    DbManager::commitChange(DbManager::Change::Remove, inactive, false));
                return {{saved.host_name_src, QList<quint32>{QHostAddress("192.0.2.42").toIPv4Address()}}};
            },
            true);
        QCOMPARE(queried, QStringList{saved.host_name_src});
        QVERIFY(removed);
        QVERIFY(refreshed.has_value());
        QVERIFY(refreshed->rows.isEmpty());
    }

    void temporaryDnsFailureKeepsTheCachedSourceWhenTheDestinationRecovers() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        SqliteRuleRow saved = exampleRule();
        saved.host_name_src = "rotating.test";
        saved.host_name_dest = "second.test";
        saved.ip_dest = "198.51.100.11";
        rotatingAddresses = {QHostAddress(saved.ip_src)};
        secondHostAddresses = {QHostAddress(saved.ip_dest)};
        QVERIFY(insertRule(saved));
        bool ok = false;
        auto read = [&] { return readPolicyRows(&ok); };
        QCOMPARE(read().size(), 1);
        QVERIFY(ok);
        secondHostAddresses.clear();
        QVERIFY(read().isEmpty());
        QVERIFY(ok);
        secondHostAddresses = {QHostAddress("198.51.100.12")};
        temporaryDnsFailure = true;
        const auto restored = read();
        temporaryDnsFailure = false;
        QVERIFY(ok);
        QCOMPARE(restored.size(), 1);
        QCOMPARE(restored.first().ip_src, saved.ip_src);
        QCOMPARE(restored.first().ip_dest, QString("198.51.100.12"));
        QVERIFY(restored.first().id_rule > saved.id_rule);
    }

    void oversizedDnsExpansionPreservesTheLastValidGroupAndUnrelatedRules() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        SqliteRuleRow named = exampleRule(), literal = named;
        named.host_name_src = "rotating.test";
        literal.port_dest = 443;
        QVERIFY(insertRules({named, literal}));
        rotatingAddresses.clear();
        for (quint32 i = 0; i <= ADS_MAX_SAVED_RULES; ++i)
            rotatingAddresses.append(QHostAddress(0xc6120000u + i));
        bool ok = false;
        auto rows = readPolicyRows(&ok);
        QList<int> ids;
        for (const auto &rule : rows)
            ids.append(rule.id_rule);
        QVERIFY(ok);
        QCOMPARE(ids, (QList<int>{literal.id_rule, named.id_rule}));
    }

    void bootPolicyRejectsDamagedTableWithoutChangingTheSnapshot_data() {
        QTest::addColumn<QString>("change");
        QTest::newRow("missing-rules") << QString("DROP TABLE rule");
        QTest::newRow("bad-saved-port") << QString("UPDATE rule SET port_src=65536");
        QTest::newRow("missing-sequence-column")
            << QString("ALTER TABLE rule_sequence RENAME COLUMN next_id TO old");
        QTest::newRow("missing-selector-key")
            << QString("ALTER TABLE dns_group RENAME COLUMN group_key TO old");
        QTest::newRow("missing-exclusion-source")
            << QString("ALTER TABLE dns_exclusion RENAME COLUMN src TO old");
        QTest::newRow("missing-endpoint-side")
            << QString("ALTER TABLE dns_endpoint RENAME COLUMN side TO old");
    }

    void bootPolicyRejectsDamagedTableWithoutChangingTheSnapshot() {
        QFETCH(QString, change);
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        SqliteRuleRow existing = exampleRule();
        QVERIFY(insertRule(existing));
        const QString path = "db_firewall.sqlite";
        QVERIFY(executeSql(path, {change}));
        const auto damaged = readFile(path);
        QList<SqliteRuleRow> previous{existing};
        QVERIFY(!readBootRows(path, previous, true));
        QCOMPARE(previous.size(), 1);
        QCOMPARE(previous.first().id_rule, existing.id_rule);
        QCOMPARE(readFile(path), damaged);
    }

    void damagedStoredRuleRejectsTheWholeSnapshot_data() {
        QTest::addColumn<QString>("update");
        for (const char *assignment :
             {"id_rule = -1", "in_out = 0", "port_src = -2", "port_dest = 65536", "proto = 4", "action = 2",
              "priority = 0", "ip_src = '::1'", "ip_dest = 'invalid'", "proto = 3, port_src = 0",
              "proto = 3, port_src = -1, port_dest = 80"})
            QTest::newRow(assignment) << QString(assignment);
    }

    void damagedStoredRuleRejectsTheWholeSnapshot() {
        QFETCH(QString, update);
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        const QString path = "db_firewall.sqlite";
        auto rule = exampleRule();
        QVERIFY(insertRule(rule));
        QVERIFY(executeSql(path, {"UPDATE rule SET " + update}));
        const auto initial = readFile(path);
        QList<SqliteRuleRow> previous{rule};
        QVERIFY(!readBootRows(path, previous));
        QVERIFY(!readBootRows(path, previous, true));
        QCOMPARE(previous.first().id_rule, rule.id_rule);
        QVERIFY(!DbManager::readSavedPolicy({}));
        QVERIFY(!insertRule(rule));
        QCOMPARE(readFile(path), initial);
    }

    void invalidPathsDoNotCreateOrReplacePolicyFiles() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(DbManager::databaseIdentity({}).isEmpty());
        QVERIFY(QFile::link("missing-target", "dangling"));
        QVERIFY(QDir().mkdir("directory"));
        for (const QString &path : QStringList{"dangling", "absent/child", "directory"}) {
            QVERIFY(!DbManager::initializePolicy(path));
            QVERIFY(!DbManager::readSavedPolicy({}, false, path));
            for (const auto change : {DbManager::Change::Add, DbManager::Change::Remove}) {
                auto failure = DbManager::commitChange(change, {exampleRule()}, false, path);
                QCOMPARE(std::get<policy::RuleChangeError>(failure), policy::RuleChangeError::Storage);
            }
        }
        QList<SqliteRuleRow> rows;
        QVERIFY(!readBootRows("absent", rows, true));
        QVERIFY(!QFileInfo::exists("missing-target"));
        QVERIFY(QFileInfo("dangling").isSymLink());
        QVERIFY(!QFileInfo::exists("absent"));
    }

    void unsupportedVersionBlocksReadMigrationAndWrite_data() {
        QTest::addColumn<int>("version");
        QTest::newRow("negative") << -1;
        QTest::newRow("future") << 3;
    }

    void unsupportedVersionBlocksReadMigrationAndWrite() {
        QFETCH(int, version);
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        const QString path = "db_firewall.sqlite";
        auto rule = exampleRule();
        QVERIFY(insertRule(rule));
        QVERIFY(executeSql(path, {"PRAGMA user_version=" + QString::number(version)}));
        const auto before = readFile(path);
        QList<SqliteRuleRow> rows;
        QVERIFY(!readBootRows(path, rows));
        QVERIFY(!readBootRows(path, rows, true));
        QVERIFY(!DbManager::initializePolicy(path));
        QVERIFY(!DbManager::readSavedPolicy({}));
        QVERIFY(!eraseRule(rule.id_rule));
        QCOMPARE(readFile(path), before);
    }

    void legacySelectorMigrationPreservesCacheExclusionsAndPriority() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        const QString path = "db_firewall.sqlite";
        QVERIFY(DbManager::initializePolicy(path));
        const QString old = R"(["ROTATING.TEST","","-","-",1,80,-1,1,0])";
        const QString second = R"(["-","-","SECOND.TEST","",2,-1,53,2,1])";
        QVERIFY(executeSql(path, {"PRAGMA user_version=0",
                                  "INSERT INTO dns_group VALUES ('" + old + "',17),('" + old.toLower() +
                                      "',31),('" + second + "',43)",
                                  "INSERT INTO dns_endpoint VALUES ('" + old + "',0,'192.0.2.7'),('" + old +
                                      "',0,'192.0.2.8')",
                                  "INSERT INTO dns_exclusion VALUES ('" + old + "','192.0.2.8','-')"}));
        const auto before = readFile(path);
        const PolicyNameResolver::Refresh unavailable = [](const QStringList &) {
            return PolicyNameResolver::Answers{};
        };
        auto boot = DbManager::readBootPolicy(path, unavailable);
        QVERIFY(boot);
        QCOMPARE(readFile(path), before);
        QCOMPARE(boot->rows.size(), 1);
        QCOMPARE(boot->rows.first().ip_src, QString("192.0.2.7"));
        QCOMPARE(boot->rows.first().priority, 17);
        for (int attempt = 0; attempt < 2; ++attempt) {
            auto current = DbManager::readSavedPolicy(unavailable);
            QVERIFY(current);
            QCOMPARE(current->rows.size(), 2);
            QCOMPARE(current->snapshot.rules().size(), std::size_t(1));
            QCOMPARE(current->snapshot.rules().front().priority.value, 17);
            QCOMPARE(current->rows.last().host_name_dest, QString("second.test"));
        }
    }

    void selectorMigrationFailureRollsBackAllTables_data() {
        QTest::addColumn<QString>("operation");
        for (const auto *operation : {"INSERT ON dns_group", "INSERT ON dns_exclusion",
                                      "INSERT ON dns_endpoint", "DELETE ON dns_endpoint"})
            QTest::newRow(operation) << QString(operation);
    }

    void selectorMigrationFailureRollsBackAllTables() {
        QFETCH(QString, operation);
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        const QString path = "db_firewall.sqlite";
        QVERIFY(DbManager::initializePolicy(path));
        const QString key = R"(["ROTATING.TEST","","-","-",1,80,-1,1,0])";
        QVERIFY(executeSql(path, {"PRAGMA user_version=0", "INSERT INTO dns_group VALUES ('" + key + "',17)",
                                  "INSERT INTO dns_endpoint VALUES ('" + key + "',0,'192.0.2.7')",
                                  "INSERT INTO dns_exclusion VALUES ('" + key + "','192.0.2.8','-')",
                                  "CREATE TRIGGER broken BEFORE " + operation +
                                      " BEGIN SELECT RAISE(ABORT,'write failure'); END"}));
        const auto before = readFile(path);
        QVERIFY(!DbManager::initializePolicy(path));
        QCOMPARE(readFile(path), before);
        QVERIFY(executeSql(path, {"DROP TRIGGER broken"}));
        QVERIFY(DbManager::initializePolicy(path));
        const auto migrated = readFile(path);
        QVERIFY(migrated.size() >= 64);
        QCOMPARE(qFromBigEndian<quint32>(migrated.constData() + 60), 2u);
    }

    void refreshKeepsTheLastSnapshotWhenAnotherWriterLocksDuringLookup() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        const QString path = "db_firewall.sqlite";
        auto rule = exampleRule();
        rule.host_name_src = "rotating.test";
        QVERIFY(insertRule(rule));
        QLockFile writer(path + ".policy.lock");
        const auto before = readFile(path);
        const auto refresh = [&](const QStringList &) {
            writer.tryLock(0);
            return PolicyNameResolver::Answers{};
        };
        QVERIFY(!DbManager::readSavedPolicy(refresh));
        QVERIFY(writer.isLocked());
        QVERIFY(!DbManager::initializePolicy(path));
        QVERIFY(!DbManager::readSavedPolicy({}));
        QCOMPARE(readFile(path), before);
        writer.unlock();
        const auto saved = DbManager::readSavedPolicy({});
        QVERIFY(saved);
        QCOMPARE(saved->rows.first().id_rule, rule.id_rule);
    }

    void failedDnsWriteRollsBackRowsAndSequence_data() {
        QTest::addColumn<QString>("failure");
        for (const char *sql :
             {"DELETE FROM rule_sequence", "DROP TABLE rule_sequence",
              "ALTER TABLE dns_group RENAME COLUMN priority TO damaged",
              "CREATE TRIGGER broken BEFORE INSERT ON dns_group BEGIN SELECT RAISE(ABORT,'group'); END",
              "CREATE TRIGGER broken BEFORE INSERT ON rule BEGIN SELECT RAISE(IGNORE); END",
              "CREATE TRIGGER broken AFTER INSERT ON rule BEGIN UPDATE rule SET proto=7; END"})
            QTest::newRow(sql) << QString(sql);
    }

    void failedDnsWriteRollsBackRowsAndSequence() {
        QFETCH(QString, failure);
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        const QString path = "db_firewall.sqlite";
        QVERIFY(DbManager::initializePolicy(path));
        QVERIFY(executeSql(path, {failure}));
        auto rule = exampleRule();
        rule.host_name_src = "rotating.test";
        const auto before = readFile(path);
        QVERIFY(!insertRule(rule));
        QCOMPARE(readFile(path), before);
        QList<SqliteRuleRow> saved;
        QVERIFY(readBootRows(path, saved));
        QVERIFY(saved.isEmpty());
    }

    void existingGroupRejectsConflictingPrioritiesAndActiveSelectorRemoval() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        auto first = exampleRule();
        first.host_name_src = "rotating.test";
        first.priority = 12;
        QVERIFY(insertRule(first));
        auto other = first;
        other.id_rule = 0;
        other.ip_src = "192.0.2.70";
        other.priority = 32;
        QVERIFY(!insertRule(other));
        first.priority = 21;
        QVERIFY(!modifyRule(first));
        QVERIFY(std::holds_alternative<policy::RuleChangeError>(
            DbManager::commitChange(DbManager::Change::Remove, {other}, false)));
        other.host_name_src = "unknown.test";
        QVERIFY(std::holds_alternative<policy::RuleChangeError>(
            DbManager::commitChange(DbManager::Change::Remove, {other}, false)));
        auto saved = readPolicyRows(nullptr, false);
        QCOMPARE(saved.size(), 1);
        QCOMPARE(saved.first().priority, 12);
    }

    void tooManySavedRulesAreRejectedAsOnePolicy() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        SqliteRuleRow existing = exampleRule();
        QVERIFY(insertRule(existing));
        const auto limit = QString::number(ADS_MAX_SAVED_RULES);
        QVERIFY(executeSql(
            "db_firewall.sqlite",
            {"WITH RECURSIVE ids(id) AS (SELECT 2 UNION ALL SELECT id+1 FROM ids WHERE id <= " + limit +
             ") INSERT INTO rule SELECT id,1,'-','-',-1,id,1,0,'-','-',id,1 FROM ids"}));
        QList<SqliteRuleRow> previous{existing};
        QVERIFY(!readBootRows("db_firewall.sqlite", previous));
        QVERIFY(!readBootRows("db_firewall.sqlite", previous, true));
        QCOMPARE(previous.size(), 1);
        QCOMPARE(previous.first().id_rule, existing.id_rule);
        bool ok = true;
        auto loaded = readPolicyRows(&ok, false, false);
        const auto count = loaded.size();
        QVERIFY(!ok);
        QCOMPARE(count, 0);
    }
};

QTEST_GUILESS_MAIN(SqlitePolicyTest)
#include "test_sqlite_policy.moc"
