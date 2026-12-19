#include "netlink_fixture.h"
#include "policy_fixture.h"
#include "wire_layout.h"
#include "Policy/adapters/netlink/netlink_codec.h"
#include "Policy/domain/automatic_rule_set.h"

#include <QtTest>
#include <algorithm>
#include <linux/genetlink.h>

using ads_test::exampleRule;

class NetlinkTransportTest : public QObject {
    Q_OBJECT

  private slots:
    void lostRepliesRequireTheExactAutomaticRuleNotJustItsId() {
        NetlinkFixture fixture;
        auto &manager = fixture.manager();
        fixture.trackRules = true;
        const policy::AutomaticRule installed{{-3}, *parseRuleMatch(exampleRule())};
        using Status = NetLinkManager::PolicyResult;
        QCOMPARE(manager.addAutomaticRule(installed), Status::Applied);
        QCOMPARE(fixture.dynamicRules.size(), 1);
        fixture.trackRules = false; // Replies can be lost even when the kernel kept the previous state.
        const auto checkDifferent = [&](auto member, auto value) {
            auto different = installed;
            different.match.*member = value;
            fixture.lostReplies = 2;
            QCOMPARE(manager.addAutomaticRule(different), Status::Rejected);
            QCOMPARE(fixture.sentCommands().last().action, GET_RULE_COMMAND);
            fixture.lostReplies = 2;
            QCOMPARE(manager.removeAutomaticRule(different), Status::Applied);
        };
        checkDifferent(&policy::RuleMatch::direction, policy::Direction::Output);
        checkDifferent(&policy::RuleMatch::source, 0xc0000264u);
        checkDifferent(&policy::RuleMatch::destination, 0xc6336405u);
        checkDifferent(&policy::RuleMatch::destination, 0u);
        checkDifferent(&policy::RuleMatch::sourcePort, 443);
        checkDifferent(&policy::RuleMatch::destinationPort, 0);
        checkDifferent(&policy::RuleMatch::protocol, policy::Protocol::Udp);
        checkDifferent(&policy::RuleMatch::verdict, policy::Verdict::Accept);
        fixture.lostReplies = 2;
        QCOMPARE(manager.removeAutomaticRule(installed), Status::Rejected);
        fixture.dynamicRules.clear();
        fixture.lostReplies = 2;
        QCOMPARE(manager.addAutomaticRule(installed), Status::Rejected);
    }

    void invalidAutomaticRulesAndFailedSendsNeverReportApplication() {
        NetlinkFixture fixture;
        const policy::AutomaticRule rule{{-3}, *parseRuleMatch(exampleRule())};
        auto invalid = rule;
        invalid.match.protocol = policy::Protocol::Icmp;
        using Status = NetLinkManager::PolicyResult;
        QCOMPARE(fixture.manager().addAutomaticRule(invalid), Status::Rejected);
        QCOMPARE(fixture.manager().removeAutomaticRule({{0}, rule.match}), Status::Rejected);
        QVERIFY(fixture.sentCommands().isEmpty());
        fixture.failSend = true;
        QCOMPARE(fixture.manager().addAutomaticRule(rule), Status::Rejected);
        QVERIFY(!fixture.manager().sendCommand(Command{CLEAR_AUTOMATIC_RULES_COMMAND}));
        QVERIFY(!fixture.manager().readFilterState());
        fixture.failSend = false;
        fixture.familyError = EACCES;
        QCOMPARE(fixture.manager().addAutomaticRule(rule), Status::Rejected);
        QCOMPARE(fixture.sentCommands().size(), 1);
        fixture.familyError = EPERM;
        QCOMPARE(fixture.manager().removeAutomaticRule(rule), Status::Rejected);
        QCOMPARE(fixture.sentCommands().size(), 2);
    }

    void changedFirewallStateInvalidatesAConcurrentRuleListing() {
        for (auto field :
             {&AdsFirewallState::owner_port, &AdsFirewallState::enabled, &AdsFirewallState::policy_ready,
              &AdsFirewallState::configured, &AdsFirewallState::hooks_active}) {
            NetlinkFixture fixture;
            fixture.observeSavedRead = [&] { fixture.firewall.*field ^= 1u; };
            const auto view = fixture.manager().inspectSavedPolicy();
            QVERIFY(view.state);
            QVERIFY(!view.saved);
        }
        NetlinkFixture fixture;
        fixture.observeSavedRead = [&] { fixture.failSend = true; };
        const auto interrupted = fixture.manager().inspectSavedPolicy();
        QVERIFY(interrupted.state);
        QVERIFY(!interrupted.saved);
    }

    void failedRetryAfterLostAcknowledgementStillNeedsReadBack() {
        NetlinkFixture fixture;
        fixture.trackRules = true;
        fixture.lostReplies = 1;
        fixture.refuseRequest = 2;
        const policy::AutomaticRule rule{{-3}, *parseRuleMatch(exampleRule())};
        using Status = NetLinkManager::PolicyResult;
        QCOMPARE(fixture.manager().addAutomaticRule(rule), Status::Applied);
        QCOMPARE(fixture.sentCommands().last().action, GET_RULE_COMMAND);
        fixture.clearSentCommands();
        fixture.lostReplies = 1;
        const auto empty = *policy::SavedPolicy::order({});
        QCOMPARE(fixture.manager().publishSavedPolicy(empty), Status::Applied);
        QCOMPARE(fixture.sentCommands().last().action, GET_FIREWALL_STATE_COMMAND);
        fixture.refuseRequest = 0;
        fixture.lostReplies = 2;
        fixture.observeSavedRead = [&] { fixture.firewall.policy_ready = false; };
        QCOMPARE(fixture.manager().publishSavedPolicy(empty), Status::Pending);
        fixture.observeSavedRead = {};
        fixture.lostReplies = 2;
        fixture.savedListUnreachable = true;
        QCOMPARE(fixture.manager().publishSavedPolicy(empty), Status::Pending);
    }

    void lostAcknowledgementRetriesTheSameRuleId() {
        NetlinkFixture link;
        SqliteRuleRow r = exampleRule();
        r.id_rule = -32;
        link.lostReplies = 1;
        QCOMPARE(link.manager().addAutomaticRule({{r.id_rule}, *parseRuleMatch(r)}),
                 policy::PublicationResult::Applied);
        QCOMPARE(link.sentCommands().size(), 2);
        for (const auto &command : link.sentCommands())
            QCOMPARE(command.ruleId, r.id_rule);
    }

    void netlinkSerializesCommandsAndDecodesDynamicRules() {
        NetlinkFixture fixture;
        SqliteRuleRow rule = exampleRule();
        rule.id_rule = -9;
        auto &link = fixture.manager();
        const auto match = *parseRuleMatch(rule);
        QCOMPARE(link.addAutomaticRule({{rule.id_rule}, match}), policy::PublicationResult::Applied);
        QCOMPARE(fixture.sentCommands().last().wireLength,
                 unsigned(NLMSG_HDRLEN + GENL_HDRLEN + NLA_HDRLEN + 12 * 4));
        auto command = fixture.sentCommands().last();
        QCOMPARE(command.action, ADD_RULE_COMMAND);
        QCOMPARE(command.ruleId, rule.id_rule);
        QCOMPARE(command.source, rule.ip_src);
        QVERIFY(command.destination.isNull());
        QCOMPARE(command.destinationPort, -1);
        QCOMPARE(command.direction, 1u);
        QCOMPARE(command.protocol, 1u);
        QCOMPARE(command.verdict, unsigned(_DROP));
        Command update{UPDATE_RULE_COMMAND, rule.id_rule};
        netlink_codec::encodeMatch(match, update);
        QVERIFY(link.sendCommand(update));
        QCOMPARE(fixture.sentCommands().last().action, UPDATE_RULE_COMMAND);
        QVERIFY(link.sendCommand(Command{DELETE_RULE_COMMAND, rule.id_rule}));
        QCOMPARE(fixture.sentCommands().last().action, DELETE_RULE_COMMAND);

        fixture.acknowledgement = false;
        QVERIFY(!link.sendCommand(Command{PAUSE_COMMAND}));
        fixture.acknowledgement = true;
        QVERIFY(link.sendCommand(Command{START_COMMAND}));

        fixture.dynamicRules = {{-2, 2, 0xc0000201, 53, 0xc6336402, -1, 2, _DROP}};
        const auto rules = link.readAutomaticPolicy();
        QCOMPARE(fixture.sentCommands().last().action, GET_DYNAMIC_RULES_COMMAND);
        QVERIFY(rules);
        QCOMPARE(rules->size(), 1u);
        const auto &loaded = rules->front();
        QCOMPARE(loaded.id.value, -2);
        QCOMPARE(loaded.match.source, std::optional<std::uint32_t>(0xc0000201));
        QCOMPARE(loaded.match.destination, std::optional<std::uint32_t>(0xc6336402));
        QCOMPARE(loaded.match.sourcePort, std::optional<std::uint16_t>(53));
        QVERIFY(!loaded.match.destinationPort);
    }

    void ruleListRetriesFromTheStartIfAPageBelongsToAnOlderSnapshot() {
        NetlinkFixture fixture;
        fixture.invalidatePageOnce = true;
        for (int i = 1; i <= 2 * ADS_RULES_PER_PAGE + 3; ++i)
            fixture.dynamicRules.append({-i, 1, 0xc0000201, -1, 0, i, 2, _DROP, ADS_RULE_ANY_DESTINATION});
        const auto loaded = fixture.manager().readAutomaticPolicy();
        QVERIFY(loaded);
        QList<int> ids;
        for (const auto &rule : *loaded)
            ids << rule.id.value;
        QCOMPARE(ids.size(), fixture.dynamicRules.size());
        for (int i = 0; i < ids.size(); ++i)
            QCOMPARE(ids.at(i), -1 - i);
        QList<uint> offsets;
        for (const auto &command : fixture.sentCommands())
            offsets << command.listOffset;
        QCOMPARE(offsets,
                 (QList<uint>{0, ADS_RULES_PER_PAGE, 0, ADS_RULES_PER_PAGE, 2 * ADS_RULES_PER_PAGE}));
    }

    void ruleListLeavesThePreviousViewIntactIfReadingTheNextPageFails_data() {
        QTest::addColumn<int>("fault");
        using Fault = NetlinkFixture::PageFault;
        QTest::newRow("missing-reply") << int(Fault::Missing);
        QTest::newRow("truncated-reply") << int(Fault::Truncated);
        QTest::newRow("inconsistent-snapshot") << int(Fault::WrongGeneration);
        QTest::newRow("invalid-count") << int(Fault::InvalidCount);
        QTest::newRow("repeated-page") << int(Fault::RepeatedOffset);
    }

    void ruleListLeavesThePreviousViewIntactIfReadingTheNextPageFails() {
        QFETCH(int, fault);
        NetlinkFixture fixture;
        fixture.pageFault = static_cast<NetlinkFixture::PageFault>(fault);
        for (int i = 1; i <= 2 * ADS_RULES_PER_PAGE + 1; ++i)
            fixture.dynamicRules.append({-i, 1, 0xc0000201, -1, 0, i, 2, _DROP, ADS_RULE_ANY_DESTINATION});
        policy::AppliedPolicy visible{{{-500}, *parseRuleMatch(exampleRule()), 0}};
        const auto read = fixture.manager().readAutomaticPolicy();
        if (read)
            visible = *read;
        QVERIFY(!read);
        QCOMPARE(visible.size(), 1u);
        QCOMPARE(visible.front().id.value, -500);
        QCOMPARE(fixture.sentCommands().size(), 2);
        QCOMPARE(fixture.sentCommands().last().listOffset, unsigned(ADS_RULES_PER_PAGE));
    }

    void continuallyChangingPolicyNeverPublishesACollectionOfMixedPages() {
        NetlinkFixture fixture;
        fixture.invalidateEveryPage = true;
        for (int i = 1; i <= ADS_RULES_PER_PAGE + 1; ++i)
            fixture.savedRules.append({i, 1, 0xc0000201, -1, 0, i, 2, _DROP, ADS_RULE_ANY_DESTINATION});
        QVERIFY(!fixture.manager().readAppliedPolicy());
        QCOMPARE(fixture.sentCommands().size(), 6);
        fixture.invalidateEveryPage = false;
        const auto recovered = fixture.manager().readAppliedPolicy();
        QVERIFY(recovered);
        QCOMPARE(recovered->size(), ADS_RULES_PER_PAGE + 1u);
    }

    void discardedNetlinkFamilyIsDiscoveredAgain_data() {
        QTest::addColumn<int>("error");
        QTest::addColumn<int>("discoveries");
        QTest::newRow("unregistered-family") << ENOENT << 2;
        QTest::newRow("changed-family") << EOPNOTSUPP << 2;
        QTest::newRow("changed-family-command") << EINVAL << 2;
        QTest::newRow("denied-request") << EACCES << 1;
    }

    void discardedNetlinkFamilyIsDiscoveredAgain() {
        QFETCH(int, error);
        QFETCH(int, discoveries);
        NetlinkFixture fixture;
        AdsFirewallState status{};
        QVERIFY(fixture.manager().getFirewallState(status));
        QCOMPARE(fixture.discoveries, 1);
        fixture.familyError = error;
        QVERIFY(!fixture.manager().getFirewallState(status));
        QVERIFY(fixture.manager().getFirewallState(status));
        QCOMPARE(fixture.discoveries, discoveries);
    }

    void netlinkRejectsNonBooleanFirewallStates() {
        NetlinkFixture fixture;
        const auto initial = fixture.firewall;
        for (auto field : {&AdsFirewallState::enabled, &AdsFirewallState::configured,
                           &AdsFirewallState::policy_ready, &AdsFirewallState::hooks_active}) {
            fixture.firewall = initial;
            fixture.firewall.*field = 2;
            AdsFirewallState status{};
            QVERIFY(!fixture.manager().getFirewallState(status));
        }
        fixture.firewall = initial;
        AdsFirewallState status{};
        QVERIFY(fixture.manager().getFirewallState(status));
        QCOMPARE(status.hooks_active, initial.hooks_active);
    }

    void failedNetlinkSocketInitializationClosesTheDescriptor_data() {
        QTest::addColumn<int>("failure");
        using Failure = NetlinkFixture::SocketFailure;
        QTest::newRow("bind") << int(Failure::Bind);
        QTest::newRow("receive-timeout") << int(Failure::ReceiveTimeout);
        QTest::newRow("send-timeout") << int(Failure::SendTimeout);
    }

    void failedNetlinkSocketInitializationClosesTheDescriptor() {
        QFETCH(int, failure);
        NetlinkFixture fixture(static_cast<NetlinkFixture::SocketFailure>(failure));
        QVERIFY(fixture.closed);
        QVERIFY(!fixture.manager().readAppliedPolicy());
        QVERIFY(fixture.sentCommands().isEmpty());
    }

    void netlinkRecoversWhenAPreviouslyUnavailableSocketCanBeBound() {
        using Failure = NetlinkFixture::SocketFailure;
        NetlinkFixture fixture(Failure::Bind);
        QVERIFY(fixture.closed);
        fixture.socketFailure = Failure::None;
        AdsFirewallState status{};
        QVERIFY(fixture.manager().getFirewallState(status));
        QCOMPARE(status.configured, fixture.firewall.configured);
        QCOMPARE(fixture.discoveries, 1);
    }

    void explicitKernelPermissionErrorRejectsReplacementWithoutReadBack() {
        NetlinkFixture fixture;
        fixture.discardReplacement = true;
        fixture.familyError = EPERM;
        const auto publication =
            fixture.manager().publishSavedPolicyWithStatus(*policy::SavedPolicy::order({}));
        QCOMPARE(publication.status, NetLinkManager::PolicyResult::Rejected);
        QVERIFY(publication.issue);
        QCOMPARE(publication.issue->stage, policy::PublicationStage::Acknowledge);
        QCOMPARE(publication.issue->reason, policy::PublicationReason::KernelRejected);
        QCOMPARE(publication.issue->systemError, EPERM);
        QCOMPARE(fixture.sentCommands().size(), 1);
        QCOMPARE(fixture.sentCommands().first().action, REPLACE_SAVED_RULES_COMMAND);
    }

    void netlinkRejectsInvalidRulesBeforeReplacingAnInstalledPolicy() {
        NetlinkFixture fixture;
        auto valid = exampleRule();
        valid.id_rule = 1;
        QCOMPARE(fixture.manager().publishSavedPolicy(*makeSavedPolicy({valid})),
                 NetLinkManager::PolicyResult::Applied);
        fixture.clearSentCommands();
        QList<SqliteRuleRow> invalid;
        const auto add = [&](auto field, auto value) {
            auto candidate = valid;
            candidate.*field = value;
            invalid.append(std::move(candidate));
        };
        add(&SqliteRuleRow::id_rule, 0);
        add(&SqliteRuleRow::in_out, 3u);
        add(&SqliteRuleRow::proto, 4u);
        add(&SqliteRuleRow::action, 2u);
        add(&SqliteRuleRow::port_src, -2);
        add(&SqliteRuleRow::port_src, 65536);
        add(&SqliteRuleRow::port_dest, -2);
        add(&SqliteRuleRow::port_dest, 65536);
        add(&SqliteRuleRow::ip_src, QString("192.0.2.invalid"));
        add(&SqliteRuleRow::ip_dest, QString("2001:db8::1"));
        add(&SqliteRuleRow::proto, 3u); // The UDP/TCP port constraint is invalid for ICMP.
        auto icmp = valid;
        icmp.proto = 3;
        icmp.port_src = -1;
        icmp.port_dest = 80;
        invalid.append(icmp);
        for (const auto &candidate : invalid)
            QVERIFY(!makeSavedPolicy({candidate}));
        QList<SqliteRuleRow> tooMany;
        for (int i = 0; i <= ADS_MAX_SAVED_RULES; ++i)
            tooMany.append(valid);
        QCOMPARE(fixture.manager().publishSavedPolicy(*makeSavedPolicy(tooMany)),
                 NetLinkManager::PolicyResult::Rejected);
        QVERIFY(fixture.sentCommands().isEmpty());
        QCOMPARE(fixture.savedRules.size(), 1);
        QCOMPARE(fixture.savedRules.first().id_rule, valid.id_rule);
    }

    void netlinkReturnsFailureWhenSendOrReplyFails() {
        NetlinkFixture fixture;
        fixture.failSend = true;
        QVERIFY(!fixture.manager().sendCommand(Command{PAUSE_COMMAND}));
        QVERIFY(fixture.sentCommands().isEmpty());
        fixture.failSend = false;
        fixture.staleReply = true;
        QVERIFY(!fixture.manager().sendCommand(Command{PAUSE_COMMAND}));
        fixture.staleReply = false;
        QVERIFY(fixture.manager().sendCommand(Command{START_COMMAND}));
    }

    void lostReplacementRepliesRequireAReadyPolicyOwnedByThisSocket_data() {
        QTest::addColumn<bool>("ready");
        QTest::addColumn<unsigned>("owner");
        QTest::addColumn<bool>("applied");
        QTest::newRow("not-ready") << false << 431u << false;
        QTest::newRow("owned-by-a-different-client") << true << 1092u << false;
        QTest::newRow("no-owner") << true << 0u << false;
        QTest::newRow("ours") << true << 431u << true;
    }

    void lostReplacementRepliesRequireAReadyPolicyOwnedByThisSocket() {
        QFETCH(bool, ready);
        QFETCH(unsigned, owner);
        QFETCH(bool, applied);
        NetlinkFixture fixture;
        fixture.firewall.policy_ready = ready;
        fixture.firewall.owner_port = owner;
        fixture.discardReplacement = true;
        fixture.lostReplies = 2;
        using Status = NetLinkManager::PolicyResult;
        QCOMPARE(fixture.manager().publishSavedPolicy(*policy::SavedPolicy::order({})),
                 applied ? Status::Applied : Status::Pending);
    }

    void ownerChangeWhileReadingThePolicyLeavesReplacementPending() {
        NetlinkFixture fixture;
        fixture.firewall.policy_ready = true;
        fixture.firewall.owner_port = fixture.claimedPort;
        fixture.discardReplacement = true;
        fixture.lostReplies = 2;
        fixture.observeSavedRead = [&] { fixture.firewall.owner_port = fixture.claimedPort + 1; };
        const auto result = fixture.manager().publishSavedPolicyWithStatus(*policy::SavedPolicy::order({}));
        QCOMPARE(result.status, NetLinkManager::PolicyResult::Pending);
        QVERIFY(result.issue);
        QCOMPARE(result.issue->reason, policy::PublicationReason::OwnerChanged);
        fixture.observeSavedRead = [&] { fixture.firewall.enabled = false; };
        const auto inspected = fixture.manager().inspectSavedPolicy();
        QVERIFY(inspected.state);
        QVERIFY(!inspected.state->enabled);
        QVERIFY(!inspected.saved);
    }
};

QTEST_GUILESS_MAIN(NetlinkTransportTest)
#include "test_netlink_transport.moc"
