#include "Policy/application/policy_operations.h"
#include "Runtime/compose.h"
#include "Policy/adapters/sqlite/dbmanager.h"
#include "Policy/adapters/sqlite/sqlite_policy_store.h"
#include "Policy/adapters/netlink/netlink_policy_kernel.h"
#include "netlink_fixture.h"
#include "policy_fixture.h"
#include "Policy/adapters/dns/policy_name_resolver.h"
#include "receiver_files.h"

#include <QtTest>

namespace {
class TestNameResolver final : public PolicyNameResolver {
  public:
    std::function<std::optional<QList<std::uint32_t>>(const QString &)> answer;
    std::function<Lookup(const QString &, int)> timedAnswer;
    Clock::time_point time{};

    Clock::time_point now() const override { return time; }
    Lookup lookupIpv4(const QString &name, int milliseconds) const override {
        return timedAnswer ? timedAnswer(name, milliseconds) : Lookup{answer(name)};
    }
};
} // namespace

using namespace ads_test;
using Status = PolicyOperations::Status;

class PolicyOperationsTest : public QObject {
    Q_OBJECT

  private slots:
    void init() {
        rotatingAddresses.clear();
        secondHostAddresses.clear();
        temporaryDnsFailure = false;
        observeRotatingLookup = {};
    }

    void unresolvedCreationCannotBecomeAWildcardRule() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        NetlinkFixture link;
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&link.manager()));

        const policy::CreateRule input{
            {policy::Direction::Input, {}, {}, 0, {}, policy::Protocol::Tcp, policy::Verdict::Drop},
            "source.test",
            "-"};
        const auto created = operations.add({input});
        QCOMPARE(created.status, Status::Rejected);
        QVERIFY(!created.persisted);
        QVERIFY(link.sentCommands().isEmpty());
        QVERIFY(operations.readSaved(false).rules.isEmpty());
    }

    void duplicateCriteriaAreCheckedAgainstTheCommittedPolicy() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        NetlinkFixture link;
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&link.manager()));

        const policy::CreateRule input{
            {policy::Direction::Input, {}, {}, 0, {}, policy::Protocol::Tcp, policy::Verdict::Drop},
            "-",
            "-"};
        auto other = input;
        other.match.sourcePort = 80;
        const auto initial = operations.add({input, input, other});
        QCOMPARE(initial.status, Status::Applied);
        QCOMPARE(initial.rows.size(), 2);

        link.clearSentCommands();
        const auto duplicate = operations.add({input});
        QCOMPARE(duplicate.status, Status::Rejected);
        const auto conflictingEdit = operations.edit({initial.rows.last().rule.id, input});
        QCOMPARE(conflictingEdit.status, Status::Rejected);
        QVERIFY(link.sentCommands().isEmpty());

        const auto unchanged = operations.edit({initial.rows.first().rule.id, input});
        QCOMPARE(unchanged.status, Status::Applied);
        QCOMPARE(operations.readSaved(false).rules.size(), 2);
    }

    void dnsAnswersKeepFailureEmptyAndResolvedAddressesDistinct() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        TestNameResolver resolver;
        NetlinkFixture link;
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&link.manager()), &resolver);
        const policy::CreateRule input{
            {policy::Direction::Input, {}, {}, 0, {}, policy::Protocol::Tcp, policy::Verdict::Drop},
            "source.test",
            "destination.test"};
        using Error = policy::RuleChangeError;

        resolver.answer = [](const QString &) -> std::optional<QList<std::uint32_t>> { return std::nullopt; };
        QCOMPARE(operations.add({input}).error, std::optional{Error::SourceLookupFailed});
        resolver.answer = [](const QString &) { return QList<std::uint32_t>{}; };
        QCOMPARE(operations.add({input}).error, std::optional{Error::SourceHasNoAddress});
        resolver.answer = [](const QString &name) {
            return name == "source.test" ? QList<std::uint32_t>{0xc000025au} : QList<std::uint32_t>{};
        };
        QCOMPARE(operations.add({input}).error, std::optional{Error::DestinationHasNoAddress});
        QVERIFY(link.sentCommands().isEmpty());

        resolver.answer = [](const QString &name) {
            return name == "source.test" ? QList<std::uint32_t>{0xc000025au, 0xc000025au, 0xc000025bu}
                                         : QList<std::uint32_t>{0xc633645au};
        };
        const auto created = operations.add({input});
        QCOMPARE(created.status, Status::Applied);
        QCOMPARE(created.rows.size(), 2);
        QCOMPARE(created.rows.at(0).rule.match.source, std::optional{0xc000025au});
        QCOMPARE(created.rows.at(1).rule.match.source, std::optional{0xc000025bu});
        QCOMPARE(created.rows.at(0).rule.priority.value, created.rows.at(1).rule.priority.value);
        QCOMPARE(created.rows.at(0).sourceName, input.sourceName);
    }

    void periodicDnsRefreshTriesEveryNameAndKeepsAddressesOnTemporaryFailure() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        TestNameResolver resolver;
        PolicyOperations operations(sqlitePolicyStore(), {}, &resolver);
        auto rule = *ruleCriteria(exampleRule());
        QList<policy::CreateRule> rules;
        for (int i = 0; i < 4; ++i) {
            rule.sourceName = QString("host%1.test").arg(i);
            rule.match.source = 0xc000025au + i;
            rules.append(rule);
        }
        QVERIFY(operations.add(rules).persisted);
        const auto initial = operations.readSaved(false);
        QVERIFY(initial.loaded());
        QStringList attempts;
        resolver.timedAnswer = [&](const QString &name, int milliseconds) -> PolicyNameResolver::Lookup {
            attempts.append(name);
            resolver.time += std::chrono::milliseconds(milliseconds);
            return {};
        };
        for (int i = 0; i < 2; ++i) {
            const auto saved = operations.synchronize(true);
            QVERIFY(saved.loaded());
            QCOMPARE(saved.rules.size(), initial.rules.size());
            for (int j = 0; j < saved.rules.size(); ++j) {
                QCOMPARE(saved.rules.at(j).rule.id.value, initial.rules.at(j).rule.id.value);
                QCOMPARE(saved.rules.at(j).rule.match, initial.rules.at(j).rule.match);
            }
        }
        QCOMPARE(QSet<QString>(attempts.begin(), attempts.end()).size(), 4);
        QVERIFY(!attempts.mid(0, 3).contains(attempts.at(3)));
    }

    void dnsSchedulingDeduplicatesNamesAndKeepsDeferredNamesFirst() {
        TestNameResolver resolver;
        QStringList attempted;
        bool saturated = true;
        resolver.timedAnswer = [&](const QString &name, int) -> PolicyNameResolver::Lookup {
            if (saturated)
                return {std::nullopt, true};
            attempted.append(name);
            return {QList<std::uint32_t>{}};
        };
        QStringList schedule;
        const QStringList input{"ONE.test", "one.test", "two.test"};
        QVERIFY(resolver.resolveNames(input, &schedule).isEmpty());
        saturated = false;
        const auto answers = resolver.resolveNames(input, &schedule);
        QCOMPARE(attempted, (QStringList{"one.test", "two.test"}));
        QCOMPARE(answers.size(), 2);
        QVERIFY(answers.value("one.test") && answers.value("one.test")->isEmpty());
    }

    void creationBudgetRejectsTheEntireBatchBeforeWriting() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        NetlinkFixture link;
        TestNameResolver resolver;
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&link.manager()), &resolver);
        auto rule = *ruleCriteria(exampleRule());
        rule.match.source.reset();
        QList<policy::CreateRule> rules;
        for (int i = 0; i < 10; ++i) {
            rule.sourceName = QString("host%1.test").arg(i);
            rules.append(rule);
        }
        QList<int> timeouts;
        bool slow = true;
        resolver.timedAnswer = [&](const QString &, int milliseconds) -> PolicyNameResolver::Lookup {
            timeouts.append(milliseconds);
            if (slow)
                resolver.time += std::chrono::milliseconds(milliseconds);
            return {QList<std::uint32_t>{0xc000025au}};
        };
        const auto timeout = operations.add(rules);
        QCOMPARE(timeout.error, std::optional{policy::RuleChangeError::DnsBudgetExceeded});
        QCOMPARE(timeouts, (QList<int>{1000, 1000, 1000}));
        QVERIFY(!timeout.persisted);
        timeouts.clear();
        slow = false;
        const auto exhausted = operations.add(rules);
        QCOMPARE(exhausted.error, timeout.error);
        QCOMPARE(timeouts.size(), 8);
        QVERIFY(!exhausted.persisted);
        QVERIFY(operations.readSaved(false).rules.isEmpty());
        QVERIFY(link.sentCommands().isEmpty());
    }

    void duplicateIntroducedDuringDnsLookupIsRejectedAtCommit() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        TestNameResolver resolver;
        NetlinkFixture link;
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&link.manager()), &resolver);
        PolicyOperations otherWriter(sqlitePolicyStore());
        const policy::CreateRule input{
            {policy::Direction::Input, {}, {}, 0, {}, policy::Protocol::Tcp, policy::Verdict::Drop},
            "SOURCE.test",
            "-"};
        auto resolved = input;
        resolved.sourceName = "source.test";
        resolved.match.source = 0xc000025au;
        std::optional<Status> inserted;
        resolver.answer = [&](const QString &) {
            inserted = otherWriter.add({resolved}).status;
            return QList<std::uint32_t>{*resolved.match.source};
        };
        const auto duplicate = operations.add({input});
        QCOMPARE(inserted, std::optional{Status::SavedLocally});
        QCOMPARE(duplicate.error, std::optional{policy::RuleChangeError::Duplicate});
        QVERIFY(link.sentCommands().isEmpty());
        QCOMPARE(operations.readSaved(false).rules.size(), 1);
    }

    void typedEditPreservesIdAndPriorityAndPublishesZeroPort() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        NetlinkFixture link;
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&link.manager()));
        const policy::CreateRule input{
            {policy::Direction::Input, {}, {}, {}, {}, policy::Protocol::Tcp, policy::Verdict::Drop},
            "-",
            "-"};
        const auto created = operations.add({input});
        QCOMPARE(created.status, Status::Applied);
        const auto initial = created.rows.first().rule;
        QCOMPARE(link.savedRules.first().src_port, -1);

        auto criteria = input;
        criteria.match.sourcePort = 0;
        const auto edited = operations.edit({initial.id, criteria});
        QCOMPARE(edited.status, Status::Applied);
        QCOMPARE(edited.rows.first().rule.id.value, initial.id.value);
        QCOMPARE(edited.rows.first().rule.priority.value, initial.priority.value);
        QCOMPARE(link.savedRules.first().src_port, 0);

        const auto desired = operations.readSaved(false);
        QVERIFY(desired.desired);
        QCOMPARE(desired.desired->rules().front().match.sourcePort, std::optional<std::uint16_t>(0));
        const auto confirmed = operations.inspect();
        QVERIFY(confirmed.saved);
        QCOMPARE(confirmed.saved->front().match.sourcePort, std::optional<std::uint16_t>(0));
    }

    void synchronizationPublishesOnlyActiveRulesAndDistinguishesZeroFromWildcard() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        NetlinkFixture link;
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&link.manager()));

        const SqliteRuleRow selector{0, 1, "192.0.2.12", "-", 80, -1, 1, _DROP, "-", "group.test"};
        const SqliteRuleRow literal{99, 1, "-", "0.0.0.0", -1, -1, 0, _ACCEPT, "-", "-", 88};
        const auto created = operations.add({*ruleCriteria(selector), *ruleCriteria(literal)});
        QCOMPARE(created.status, Status::Applied);
        QCOMPARE(created.rows.size(), 2);
        const auto stored = created.rows.last().rule;
        QCOMPARE(stored.id.value, 2);
        QCOMPARE(stored.priority.value, stored.id.value);
        QCOMPARE(operations.remove(created.rows.first().rule.id).status, Status::Applied);

        const auto synchronized = operations.synchronize(false);
        QCOMPARE(synchronized.status, Status::Applied);
        QCOMPARE(synchronized.rules.size(), 1);
        QCOMPARE(synchronized.inactive.size(), 1);
        QCOMPARE(synchronized.inactive.first().selector.source.name, QString("group.test"));
        QCOMPARE(synchronized.inactive.first().selector.priority.value,
                 created.rows.first().rule.priority.value);
        QCOMPARE(link.savedRules.size(), 1);
        const auto &published = link.savedRules.first();
        QCOMPARE(published.id_rule, stored.id.value);
        QCOMPARE(published.address_flags, ADS_RULE_ANY_SOURCE);
        QCOMPARE(published.dest_ip, 0u);
        QCOMPARE(published.src_port, -1);
    }

    void retriesPublishTheSameDurableSnapshotInPriorityAndIdOrder() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        NetlinkFixture link;
        link.lostReplies = 2;
        QList<int> durableCounts;
        QList<Status> competingWrites;
        link.observeReplacement = [&] {
            const auto saved = DbManager::readBootPolicy("db_firewall.sqlite", {});
            durableCounts.append(saved ? saved->rows.size() : -1);
            const SqliteRuleRow concurrent{0, 2, "-", "-", -1, -1, 0, _ACCEPT, "-", "-"};
            competingWrites.append(
                PolicyOperations(sqlitePolicyStore()).add({*ruleCriteria(concurrent)}).status);
        };
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&link.manager()));
        const SqliteRuleRow first{0, 1, "192.0.2.12", "-", 80, -1, 1, _DROP, "-", "group.test"};
        auto other = first;
        other.ip_src = "-";
        other.host_name_src = "-";
        other.action = _ACCEPT;
        auto second = first;
        second.ip_src = "192.0.2.13";

        const auto created =
            operations.add({*ruleCriteria(first), *ruleCriteria(other), *ruleCriteria(second)});
        QCOMPARE(created.status, Status::Applied);
        QCOMPARE(created.rows.size(), 3);
        QCOMPARE(durableCounts, (QList<int>{3, 3}));
        QCOMPARE(competingWrites, (QList<Status>{Status::Rejected, Status::Rejected}));
        QList<QByteArray> payloads;
        const auto sent = link.sentCommands();
        for (const auto &command : sent)
            if (command.action == REPLACE_SAVED_RULES_COMMAND)
                payloads.append(command.replacementPayload);
        QCOMPARE(payloads.size(), 2);
        QCOMPARE(payloads.first().size(), int(3 * sizeof(DynamicRuleFromKernel)));
        QCOMPARE(payloads.first(), payloads.last());
        QCOMPARE(sent.at(sent.size() - 2).action, GET_SAVED_RULES_COMMAND);
        QCOMPARE(sent.last().action, GET_FIREWALL_STATE_COMMAND);

        QCOMPARE(created.rows.first().rule.priority.value, created.rows.last().rule.priority.value);
        QVERIFY(created.rows.last().rule.id.value > created.rows.at(1).rule.id.value);
        QCOMPARE(link.savedRules.size(), 3);
        QCOMPARE(link.savedRules.at(0).id_rule, created.rows.first().rule.id.value);
        QCOMPARE(link.savedRules.at(1).id_rule, created.rows.last().rule.id.value);
        QCOMPARE(link.savedRules.at(2).id_rule, created.rows.at(1).rule.id.value);
    }

    void savedChangesReportRejectionAndReconcilePendingPolicy() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        NetlinkFixture link;
        link.trackRules = true;
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&link.manager()));

        const auto created = operations.add(
            {*ruleCriteria(SqliteRuleRow{0, 1, "192.0.2.12", "0.0.0.0", 80, -1, 1, _DROP, "-", "-"})});
        QCOMPARE(created.status, Status::Applied);
        QVERIFY(created.persisted);
        QCOMPARE(created.rows.size(), 1);
        const auto initial = created.rows.first().rule;
        QCOMPARE(link.savedRules.size(), 1);
        QCOMPARE(link.savedRules.first().id_rule, initial.id.value);

        policy::EditRule desired{initial.id, {initial.match, "-", "-"}};
        desired.criteria.match.destination.reset();
        link.acknowledgement = false;
        const auto rejected = operations.edit(desired);
        QCOMPARE(rejected.status, Status::Rejected);
        QVERIFY(!rejected.persisted);
        QCOMPARE(operations.readSaved(false).rules.first().rule.match.destination, initial.match.destination);
        QCOMPARE(link.savedRules.first().address_flags & ADS_RULE_ANY_DESTINATION, 0u);

        link.acknowledgement = true;
        link.discardReplacement = true;
        link.lostReplies = 2;
        const auto pending = operations.edit(desired);
        QCOMPARE(pending.status, Status::Pending);
        QVERIFY(pending.persisted);
        QCOMPARE(pending.rows.first().rule.id.value, initial.id.value);
        QCOMPARE(pending.rows.first().rule.priority.value, initial.priority.value);
        const auto stored = operations.readSaved(false);
        QVERIFY(stored.loaded());
        QCOMPARE(stored.rules.first().rule.match.destination, desired.criteria.match.destination);
        QCOMPARE(link.savedRules.first().address_flags & ADS_RULE_ANY_DESTINATION, 0u);

        link.discardReplacement = false;
        const auto synchronized = operations.synchronize(false);
        QVERIFY(synchronized.loaded());
        QCOMPARE(synchronized.status, Status::Applied);
        QCOMPARE(link.savedRules.first().id_rule, initial.id.value);
        QCOMPARE(link.savedRules.first().address_flags & ADS_RULE_ANY_DESTINATION, ADS_RULE_ANY_DESTINATION);
        QCOMPARE(operations.remove(synchronized.rules.first().rule.id).status, Status::Applied);
        QVERIFY(operations.readSaved(false).rules.isEmpty());
        QVERIFY(link.savedRules.isEmpty());
    }

    void filterChangesDistinguishRejectionAndUnavailableReadback() {
        NetlinkFixture link;
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&link.manager()));
        const auto initial = operations.inspect();
        QVERIFY(initial.state);
        QCOMPARE(initial.state->enabled, true);

        link.acknowledgement = false;
        const auto rejected = operations.inspect(false);
        QCOMPARE(rejected.change, std::optional{Status::Rejected});
        QVERIFY(rejected.state);
        QCOMPARE(rejected.state->enabled, true);

        link.acknowledgement = true;
        link.failSend = true;
        const auto pending = operations.inspect(false);
        QCOMPARE(pending.change, std::optional{Status::Pending});
        QVERIFY(!pending.state);

        link.failSend = false;
        link.lostReplies = 1;
        const auto applied = operations.inspect(false);
        QCOMPARE(applied.change, std::optional{Status::Applied});
        QVERIFY(applied.state);
        QCOMPARE(applied.state->enabled, false);
        QCOMPARE(link.firewall.enabled, 0u);
    }

    void readAndInspectionKeepDesiredPriorityAndAppliedOrderDistinct() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        NetlinkFixture link;
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&link.manager()));
        const SqliteRuleRow first{0, 1, "-", "0.0.0.0", -1, 80, 1, _DROP, "-", "-"};
        const SqliteRuleRow second{0, 1, "-", "-", -1, -1, 0, _ACCEPT, "-", "-"};
        const auto created = operations.add({*ruleCriteria(first), *ruleCriteria(second)});
        QCOMPARE(created.status, Status::Applied);
        QCOMPARE(link.savedRules.size(), 2);
        const auto firstId = created.rows.first().rule.id.value;
        link.savedRules.swapItemsAt(0, 1);
        link.packetsMatched.insert(firstId, 17);
        link.clearSentCommands();

        const auto desired = operations.readSaved(false);
        QCOMPARE(desired.status, Status::SavedLocally);
        QCOMPARE(desired.rules.last().rule.priority.value, firstId);
        QVERIFY(link.sentCommands().isEmpty());

        const auto applied = operations.inspect();
        QVERIFY(applied.state && applied.state->enabled);
        QVERIFY(applied.saved);
        QCOMPARE(applied.saved->size(), 2);
        QCOMPARE(applied.saved->front().id.value, created.rows.last().rule.id.value);
        QCOMPARE(applied.saved->back().id.value, firstId);
        QCOMPARE(applied.saved->back().match.destination, std::optional<std::uint32_t>(0));
        QCOMPARE(applied.saved->back().packetsMatched, std::uint64_t(17));
    }

    void staleSnapshotAfterLostRepliesLeavesDesiredPolicyPending() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter("ADS"));
        QVERIFY(copyDatabaseFixture());
        NetlinkFixture link;
        link.trackRules = true;
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&link.manager()));
        SqliteRuleRow input = exampleRule();
        input.ip_dest = "0.0.0.0";
        const auto created = operations.add({*ruleCriteria(input)});
        QVERIFY(created.persisted);
        SqliteRuleRow updated = toSqliteRow(created.rows.first());
        updated.ip_dest = "-";
        link.discardReplacement = true;
        link.lostReplies = 2;
        const auto edited = operations.edit({{updated.id_rule}, *ruleCriteria(updated)});
        QVERIFY(edited.persisted);
        QCOMPARE(edited.status, PolicyOperations::Status::Pending);
        QCOMPARE(link.sentCommands().last().action, GET_SAVED_RULES_COMMAND);
        QCOMPARE(link.savedRules.first().dest_ip, 0u);
        QCOMPARE(link.savedRules.first().address_flags & ADS_RULE_ANY_DESTINATION, 0u);

        auto loaded = readPolicyRows();
        QString destination;
        for (const SqliteRuleRow &r : loaded)
            if (r.id_rule == updated.id_rule)
                destination = r.ip_dest;
        QCOMPARE(destination, QString("-"));
        link.discardReplacement = false;
        QCOMPARE(operations.synchronize(false).status, PolicyOperations::Status::Applied);
        QCOMPARE(link.savedRules.first().address_flags & ADS_RULE_ANY_DESTINATION, ADS_RULE_ANY_DESTINATION);
    }

    void missingAcknowledgementsAndReadbackKeepAnAppliedChangeInSqlite() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        NetlinkFixture link;
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&link.manager()));
        link.lostReplies = 2;
        link.savedListUnreachable = true;
        const auto created = operations.add({*ruleCriteria(exampleRule())});
        QVERIFY(created.persisted);
        QCOMPARE(created.status, PolicyOperations::Status::Pending);
        const auto rule = toSqliteRow(created.rows.first());
        QCOMPARE(link.savedRules.first().id_rule, rule.id_rule);
        auto loaded = readPolicyRows();
        QCOMPARE(loaded.size(), 1);
        QCOMPARE(loaded.first().id_rule, rule.id_rule);

        link.lostReplies = 2;
        const auto removed = operations.remove(policy::RuleId{rule.id_rule});
        QVERIFY(removed.persisted);
        QCOMPARE(removed.status, PolicyOperations::Status::Pending);
        QVERIFY(link.savedRules.isEmpty());
        loaded = readPolicyRows();
        QVERIFY(loaded.isEmpty());
    }

    void kernelReceivesTheSnapshotOnlyAfterTheDesiredPolicyIsDurable() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        NetlinkFixture link;
        bool durable = false;
        link.observeReplacement = [&] {
            QList<SqliteRuleRow> saved;
            durable = readBootRows("db_firewall.sqlite", saved) && saved.size() == 1;
        };
        const PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&link.manager()));
        QVERIFY(operations.add({*ruleCriteria(exampleRule())}).persisted);
        QVERIFY(durable);
    }

    void bootThroughSymlinkSharesTheWritersLock() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(initializePolicyFile("db_firewall.sqlite"));
        QVERIFY(QFile::link(QFileInfo("db_firewall.sqlite").absoluteFilePath(), "alias.sqlite"));
        QLockFile writer(QFileInfo("db_firewall.sqlite").absoluteFilePath() + ".policy.lock");
        QVERIFY(writer.tryLock());
        const auto result = loadPolicyAtStartup("alias.sqlite");
        QCOMPARE(result.status, PolicyOperations::BootStatus::LockFailed);
        QVERIFY(result.issue);
        QCOMPARE(result.issue->reason, policy::PublicationReason::StorageBusy);
    }

    void rejectedPolicyDoesNotRollBackAConcurrentExternalSqliteEdit() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        SqliteRuleRow edited = exampleRule(), unrelated = edited;
        unrelated.port_dest = 443;
        QVERIFY(insertRules({edited, unrelated}));
        NetlinkFixture link;
        bool externalEdit = false;
        link.acknowledgement = false;
        link.observeReplacement = [&] {
            externalEdit = executeSql(
                "db_firewall.sqlite",
                {
                    QString("UPDATE rule SET port_dest=8443 WHERE id_rule=%1").arg(unrelated.id_rule),
                });
        };
        edited.port_dest = 8080;
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&link.manager()));
        const auto result = operations.edit({{edited.id_rule}, *ruleCriteria(edited)});
        QCOMPARE(result.status, PolicyOperations::Status::Pending);
        QVERIFY(!result.persisted);
        QVERIFY(externalEdit);
        QList<SqliteRuleRow> stored;
        QVERIFY(readBootRows("db_firewall.sqlite", stored));
        QCOMPARE(stored.size(), 2);
        QCOMPARE(stored.first().id_rule, unrelated.id_rule);
        QCOMPARE(stored.first().port_dest, 8443);
        QCOMPARE(stored.last().id_rule, edited.id_rule);
        QCOMPARE(stored.last().port_dest, 8080);
        QVERIFY(link.savedRules.isEmpty());
    }

    void editingAResolvedPairPinsTheNewAddressAndExcludesTheOldOne() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        NetlinkFixture link;
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&link.manager()),
                                    &systemNameResolver());
        SqliteRuleRow named = exampleRule();
        named.host_name_src = "rotating.test";
        rotatingAddresses = {QHostAddress(named.ip_src), QHostAddress("192.0.2.14")};
        const auto created = operations.add({*ruleCriteria(named)});
        QCOMPARE(created.status, PolicyOperations::Status::Applied);
        auto edit = toSqliteRow(created.rows.first());
        edit.ip_src = "192.0.2.20";
        const auto edited = operations.edit({{edit.id_rule}, *ruleCriteria(edit)});
        QCOMPARE(edited.status, PolicyOperations::Status::Applied);
        QCOMPARE(edited.rows.first().sourceName, QString("-"));

        QCOMPARE(operations.synchronize(true).status, PolicyOperations::Status::Applied);
        QCOMPARE(link.savedRules.size(), 2);
        QCOMPARE(link.savedRules.first().id_rule, edit.id_rule);
        QCOMPARE(link.savedRules.first().src_ip, QHostAddress(edit.ip_src).toIPv4Address());
        QCOMPARE(link.savedRules.last().src_ip, QHostAddress("192.0.2.14").toIPv4Address());
    }

    void failingRuleBatchLeavesTheSavedAndActivePoliciesIntact_data() {
        QTest::addColumn<QString>("failure");
        QTest::newRow("invalid-next-id") << QString("UPDATE rule_sequence SET next_id=0");
        QTest::newRow("id-space-exhausted") << QString("UPDATE rule_sequence SET next_id=2147483648");
        QTest::newRow("sequence-write-rejected")
            << QString("CREATE TRIGGER fail_update BEFORE UPDATE ON rule_sequence "
                       "BEGIN SELECT RAISE(ABORT,'sequence not writable'); END");
        QTest::newRow("second-rule-rejected")
            << QString("CREATE TRIGGER fail_insert BEFORE INSERT ON rule WHEN NEW.port_src=1234 "
                       "BEGIN SELECT RAISE(ABORT,'rule not writable'); END");
    }

    void failingRuleBatchLeavesTheSavedAndActivePoliciesIntact() {
        QFETCH(QString, failure);
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        NetlinkFixture link;
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&link.manager()));
        const auto created = operations.add({*ruleCriteria(exampleRule())});
        QVERIFY(created.persisted);
        const auto existing = toSqliteRow(created.rows.first());
        const QString path = "db_firewall.sqlite";
        QVERIFY(executeSql(path, {failure}));
        SqliteRuleRow first = exampleRule(), second = exampleRule();
        first.port_src = 1233;
        second.port_src = 1234;
        link.clearSentCommands();
        const auto result = operations.add({*ruleCriteria(first), *ruleCriteria(second)});
        QCOMPARE(result.status, PolicyOperations::Status::Rejected);
        QVERIFY(!result.persisted);
        QVERIFY(result.rows.isEmpty());
        QVERIFY(link.sentCommands().isEmpty());
        QList<SqliteRuleRow> saved;
        QVERIFY(readBootRows(path, saved));
        QCOMPARE(saved.size(), 1);
        QCOMPARE(saved.first().id_rule, existing.id_rule);
        QCOMPARE(link.savedRules.size(), 1);
        QCOMPARE(link.savedRules.first().id_rule, existing.id_rule);
    }

    void concurrentPolicyWriterPreventsReadingOrReplacingTheSnapshot() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        NetlinkFixture link;
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&link.manager()));
        const auto created = operations.add({*ruleCriteria(exampleRule())});
        QVERIFY(created.persisted);
        const auto saved = toSqliteRow(created.rows.first());
        link.clearSentCommands();
        QLockFile writer("db_firewall.sqlite.policy.lock");
        QVERIFY(writer.tryLock(0));
        bool ok = true;
        auto loaded = readPolicyRows(&ok, true, true);
        const auto count = loaded.size();
        QVERIFY(!ok);
        QCOMPARE(count, 0);
        QCOMPARE(operations.remove(policy::RuleId{saved.id_rule}).status, PolicyOperations::Status::Rejected);
        QVERIFY(link.sentCommands().isEmpty());
        QCOMPARE(link.savedRules.size(), 1);
        writer.unlock();
        QCOMPARE(operations.remove(policy::RuleId{saved.id_rule}).status, PolicyOperations::Status::Applied);
        QVERIFY(link.savedRules.isEmpty());
    }
};

QTEST_GUILESS_MAIN(PolicyOperationsTest)
#include "test_policy_operations.moc"
