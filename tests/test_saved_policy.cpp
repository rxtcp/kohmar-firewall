#include "Policy/domain/saved_policy.h"
#include "Policy/domain/dns_selector.h"
#include "Policy/domain/automatic_rule_set.h"

#include <QtTest>

using namespace policy;

class SavedPolicyTest : public QObject {
    Q_OBJECT

  private slots:
    void snapshotOrdersByEffectivePriorityThenId() {
        const RuleMatch match{Direction::Input, {}, 0, {}, 0, Protocol::Tcp, Verdict::Drop};
        const auto snapshot = SavedPolicy::order({{{9}, {4}, match}, {{4}, {0}, match}, {{2}, {4}, match}});
        QVERIFY(snapshot);
        QCOMPARE(snapshot->rules().size(), size_t{3});
        QCOMPARE(snapshot->rules()[0].id.value, 2);
        QCOMPARE(snapshot->rules()[1].id.value, 4);
        QCOMPARE(snapshot->rules()[2].id.value, 9);
        QCOMPARE(snapshot->rules()[1].priority.value, 4);

        const auto &conditions = snapshot->rules().front().match;
        QVERIFY(!conditions.source);
        QCOMPARE(conditions.destination, std::optional<std::uint32_t>{0});
        QVERIFY(!conditions.sourcePort);
        QCOMPARE(conditions.destinationPort, std::optional<std::uint16_t>{0});
    }

    void snapshotRejectsUnassignedIdsAndPortsOnIcmpRules() {
        RuleMatch match{Direction::Output, {}, {}, {}, {}, Protocol::Icmp, Verdict::Accept};
        QVERIFY(!SavedPolicy::order({{{0}, {0}, match}}));
        match.sourcePort = 0;
        QVERIFY(!SavedPolicy::order({{{1}, {0}, match}}));
    }

    void dnsTimeoutUsesCachedAddressesAndAnEmptyReplyClearsThem() {
        const DnsEndpoint endpoint{"router.test", {}};
        const QStringList cached{"192.0.2.1"}, saved{"192.0.2.2", "192.0.2.2"};
        const auto unavailable = endpoint.addresses(std::nullopt, cached, saved);
        QCOMPARE(unavailable.values, cached);
        QVERIFY(!unavailable.updateCache);
        const auto legacy = endpoint.addresses(std::nullopt, {}, saved);
        QCOMPARE(legacy.values, QStringList{"192.0.2.2"});
        QVERIFY(legacy.updateCache);
        const auto empty = endpoint.addresses(QStringList{}, cached, saved);
        QVERIFY(empty.values.isEmpty());
        QVERIFY(empty.updateCache);
    }

    void dnsExpansionKeepsExistingPairsAndRespectsExclusionsAndCapacity() {
        using PairChange = DnsSelector::ResolvedPairChange;
        const DnsSelector selector{{"group.test", {}}, {{}, "-"}, {8}};
        const QList<DnsSelector::ResolvedPair> current{{{"192.0.2.3", "-"}, {3}}, {{"192.0.2.2", "-"}, {8}}};
        const QStringList sources{"192.0.2.4", "192.0.2.3", "192.0.2.1"};
        const QSet<DnsAddressPair> excluded{{"192.0.2.1", "-"}};
        const auto expansion = selector.expand(sources, {"-"}, excluded, current, 0);
        QVERIFY(expansion);
        QCOMPARE(expansion->changes, (QList<PairChange>{PairChange::SetPriority, PairChange::Remove}));
        QCOMPARE(expansion->added, (QList<DnsAddressPair>{{"192.0.2.4", "-"}}));
        QCOMPARE(expansion->remaining, 0);
        QVERIFY(!selector.expand(sources, {"-"}, {}, current, 0));
    }

    void automaticRuleReusesRequestsUntilReadbackConfirmsOrExpiresThem() {
        AutomaticRuleSet rules;
        const RuleMatch match{Direction::Input, 0, {}, {}, 443, Protocol::Tcp, Verdict::Drop};
        rules.reconcile({{{-7}, {Direction::Input, {}, {}, {}, {}, Protocol::Any, Verdict::Accept}, 12}});
        const auto queued = rules.request(match);
        QVERIFY(queued && queued->queued);
        QCOMPARE(queued->rule.id.value, -8);
        QVERIFY(rules.beginNext());
        QVERIFY(rules.complete(PublicationResult::Pending));
        QCOMPARE(rules.confirmed().size(), size_t{1});

        const auto repeated = rules.request(match);
        QVERIFY(repeated && !repeated->queued);
        QCOMPARE(repeated->rule.id.value, -8);
        const auto reconciled = rules.reconcile({{{-8}, match, 3}});
        QCOMPARE(reconciled.expired.size(), size_t{1});
        QCOMPARE(reconciled.expired.front().value, -7);
        QCOMPARE(reconciled.resolved.size(), size_t{1});
        QCOMPARE(reconciled.resolved.front().id.value, -8);
        QCOMPARE(rules.confirmed().front().packetsMatched, std::uint64_t{3});
        QVERIFY(rules.withdrawn(queued->rule));
        QVERIFY(rules.confirmed().empty());
        const auto retry = rules.request(match);
        QVERIFY(retry && rules.cancel(retry->rule.id));
        QCOMPARE(retry->rule.id.value, -9);
        QVERIFY(!rules.beginNext());
    }
};

QTEST_APPLESS_MAIN(SavedPolicyTest)
#include "test_saved_policy.moc"
