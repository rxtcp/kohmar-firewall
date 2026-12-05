#include "ADS/policy_operations.h"
#include "Common/dbmanager.h"
#include "netlink_fixture.h"
#include "receiver_files.h"

#include <QtTest>

using Status = PolicyOperations::Status;

class PolicyOperationsTest : public QObject {
    Q_OBJECT

  private slots:
    void retriesPublishTheSameDurableSnapshotInPriorityAndIdOrder() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        NetlinkFixture link;
        link.lostReplies = 2;
        QList<int> durableCounts;
        link.observeReplacement = [&] {
            QList<Rule> saved;
            durableCounts.append(DbManager::loadBootPolicy("db_firewall.sqlite", saved) ? saved.size() : -1);
        };
        PolicyOperations operations(&link.manager());
        const Rule first{0, 1, "192.0.2.12", "-", 80, -1, 1, _DROP, "-", "group.test"};
        auto other = first;
        other.ip_src = "-";
        other.host_name_src = "-";
        other.action = _ACCEPT;
        auto second = first;
        second.ip_src = "192.0.2.13";

        const auto created = operations.add({first, other, second});
        QCOMPARE(created.status, Status::Applied);
        QCOMPARE(created.rows.size(), 3);
        QCOMPARE(durableCounts, (QList<int>{3, 3}));
        QList<QByteArray> payloads;
        const auto sent = link.sentCommands();
        for (const auto &command : sent)
            if (command.action == REPLACE_SAVED_RULES_COMMAND)
                payloads.append(command.replacementPayload);
        QCOMPARE(payloads.size(), 2);
        QCOMPARE(payloads.first().size(), int(3 * sizeof(DynamicRuleFromKernel)));
        QCOMPARE(payloads.first(), payloads.last());
        QCOMPARE(sent.last().action, GET_SAVED_RULES_COMMAND);

        QCOMPARE(created.rows.first().priority, created.rows.last().priority);
        QVERIFY(created.rows.last().id_rule > created.rows.at(1).id_rule);
        QCOMPARE(link.savedRules.size(), 3);
        QCOMPARE(link.savedRules.at(0).id_rule, created.rows.first().id_rule);
        QCOMPARE(link.savedRules.at(1).id_rule, created.rows.last().id_rule);
        QCOMPARE(link.savedRules.at(2).id_rule, created.rows.at(1).id_rule);
    }

    void savedChangesReportRejectionAndReconcilePendingPolicy() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        NetlinkFixture link;
        link.trackRules = true;
        PolicyOperations operations(&link.manager());

        const auto created =
            operations.add({Rule{0, 1, "192.0.2.12", "0.0.0.0", 80, -1, 1, _DROP, "-", "-"}});
        QCOMPARE(created.status, Status::Applied);
        QVERIFY(created.persisted);
        QCOMPARE(created.rows.size(), 1);
        const auto initial = created.rows.first();
        QCOMPARE(link.savedRules.size(), 1);
        QCOMPARE(link.savedRules.first().id_rule, initial.id_rule);

        auto desired = initial;
        desired.ip_dest = "-";
        desired.priority = initial.priority + 100;
        link.acknowledgement = false;
        const auto rejected = operations.edit(desired);
        QCOMPARE(rejected.status, Status::Rejected);
        QVERIFY(!rejected.persisted);
        QCOMPARE(operations.readSaved(false).rules.first().ip_dest, initial.ip_dest);
        QCOMPARE(link.savedRules.first().address_flags & ADS_RULE_ANY_DESTINATION, 0u);

        link.acknowledgement = true;
        link.discardReplacement = true;
        link.lostReplies = 2;
        const auto pending = operations.edit(desired);
        QCOMPARE(pending.status, Status::Pending);
        QVERIFY(pending.persisted);
        QCOMPARE(pending.rows.first().id_rule, initial.id_rule);
        QCOMPARE(pending.rows.first().priority, initial.priority);
        const auto stored = operations.readSaved(false);
        QVERIFY(stored.loaded);
        QCOMPARE(stored.rules.first().ip_dest, desired.ip_dest);
        QCOMPARE(link.savedRules.first().address_flags & ADS_RULE_ANY_DESTINATION, 0u);

        link.discardReplacement = false;
        const auto synchronized = operations.synchronize(false);
        QVERIFY(synchronized.loaded);
        QCOMPARE(synchronized.status, Status::Applied);
        QCOMPARE(link.savedRules.first().id_rule, initial.id_rule);
        QCOMPARE(link.savedRules.first().address_flags & ADS_RULE_ANY_DESTINATION, ADS_RULE_ANY_DESTINATION);
        QCOMPARE(operations.remove(synchronized.rules.first()).status, Status::Applied);
        QVERIFY(operations.readSaved(false).rules.isEmpty());
        QVERIFY(link.savedRules.isEmpty());
    }

    void filterChangesDistinguishRejectionAndUnavailableReadback() {
        NetlinkFixture link;
        PolicyOperations operations(&link.manager());
        const auto initial = operations.inspect();
        QVERIFY(initial.state);
        QCOMPARE(initial.state->enabled, 1u);

        link.acknowledgement = false;
        const auto rejected = operations.inspect(false);
        QCOMPARE(rejected.change, std::optional{Status::Rejected});
        QVERIFY(rejected.state);
        QCOMPARE(rejected.state->enabled, 1u);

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
        QCOMPARE(applied.state->enabled, 0u);
        QCOMPARE(link.firewall.enabled, 0u);
    }
};

QTEST_GUILESS_MAIN(PolicyOperationsTest)
#include "test_policy_operations.moc"
