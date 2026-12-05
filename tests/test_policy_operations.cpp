#include "Policy/application/policy_operations.h"
#include "Common/dbmanager.h"
#include "Common/policy_backend.h"
#include "netlink_fixture.h"
#include "receiver_files.h"

#include <QtTest>

using Status = PolicyOperations::Status;

class PolicyOperationsTest : public QObject {
    Q_OBJECT

  private slots:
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

        const Rule selector{0, 1, "192.0.2.12", "-", 80, -1, 1, _DROP, "-", "group.test"};
        const Rule literal{99, 1, "-", "0.0.0.0", -1, -1, 0, _ACCEPT, "-", "-", 88};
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
            QList<Rule> saved;
            durableCounts.append(DbManager::loadBootPolicy("db_firewall.sqlite", saved) ? saved.size() : -1);
            const Rule concurrent{0, 2, "-", "-", -1, -1, 0, _ACCEPT, "-", "-"};
            competingWrites.append(
                PolicyOperations(sqlitePolicyStore()).add({*ruleCriteria(concurrent)}).status);
        };
        PolicyOperations operations(sqlitePolicyStore(), bindPolicyKernel(&link.manager()));
        const Rule first{0, 1, "192.0.2.12", "-", 80, -1, 1, _DROP, "-", "group.test"};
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
        QCOMPARE(sent.last().action, GET_SAVED_RULES_COMMAND);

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

        const auto created =
            operations.add({*ruleCriteria(Rule{0, 1, "192.0.2.12", "0.0.0.0", 80, -1, 1, _DROP, "-", "-"})});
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
        const Rule first{0, 1, "-", "0.0.0.0", -1, 80, 1, _DROP, "-", "-"};
        const Rule second{0, 1, "-", "-", -1, -1, 0, _ACCEPT, "-", "-"};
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
};

QTEST_GUILESS_MAIN(PolicyOperationsTest)
#include "test_policy_operations.moc"
