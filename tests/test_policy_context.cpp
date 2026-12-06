#include "Policy/application/policy_operations.h"

#include <QtTest>

namespace {
const policy::CreateRule input{
    {policy::Direction::Input, {}, {}, 0, {}, policy::Protocol::Tcp, policy::Verdict::Drop}, "-", "-"};

class Store final : public PolicyStore {
    class Write final : public CommittedChange {
      public:
        Write(const Store &store, policy::SavedRule rule)
            : store(store), desired(*policy::SavedPolicy::order({rule})), rule(rule) {
            store.locked = true;
        }

        ~Write() override { store.locked = false; }
        const policy::SavedPolicy &snapshot() const override { return desired; }
        QList<policy::ResolvedRule> takeRules() override { return {{rule, "-", "-"}}; }
        bool restore() override {
            store.restoredWhileLocked = store.locked;
            return store.canRestore;
        }

      private:
        const Store &store;
        policy::SavedPolicy desired;
        policy::SavedRule rule;
    };

  public:
    Commit commit(const policy::PolicyChange &change, bool keepPrevious) const override {
        const auto *created = std::get_if<QList<policy::CreateRule>>(&change);
        if (!created || created->size() != 1 || !keepPrevious)
            return policy::RuleChangeError::InvalidRule;
        return std::make_unique<Write>(*this, policy::SavedRule{{7}, {4}, created->first().match});
    }
    std::unique_ptr<Snapshot> read(const PolicyNameResolver::Refresh &) const override { return {}; }
    bool validate(const QString &, const PolicyNameResolver::Refresh &) const override { return false; }
    BootRead readForBoot(const QString &, const PolicyNameResolver::Refresh &) const override {
        return BootError::InvalidDatabase;
    }

    bool canRestore = true;
    mutable bool locked = false;
    mutable bool restoredWhileLocked = false;
};

class Kernel final : public PolicyKernel {
  public:
    explicit Kernel(const Store &store) : store(store) {}

    policy::PublicationResult publishSavedPolicy(const policy::SavedPolicy &snapshot) const override {
        publishedWhileLocked = store.locked;
        sent = snapshot.rules();
        return result;
    }
    policy::PublicationResult setFiltering(bool) const override {
        return policy::PublicationResult::Rejected;
    }
    std::optional<policy::FilterState> readFilterState() const override { return {}; }
    std::optional<policy::AppliedPolicy> readAppliedPolicy() const override { return {}; }
    std::optional<policy::AppliedPolicy> readAutomaticPolicy() const override { return {}; }
    policy::PublicationResult addAutomaticRule(const policy::AutomaticRule &) const override {
        return policy::PublicationResult::Rejected;
    }
    policy::PublicationResult removeAutomaticRule(const policy::AutomaticRule &) const override {
        return policy::PublicationResult::Rejected;
    }
    bool clearAutomaticRules() const override { return false; }

    const Store &store;
    policy::PublicationResult result = policy::PublicationResult::Applied;
    mutable bool publishedWhileLocked = false;
    mutable std::vector<policy::SavedRule> sent;
};
} // namespace

class PolicyContextTest : public QObject {
    Q_OBJECT

  private slots:
    void publishesCommittedPolicyAndOnlyRestoresConfirmedRejection_data() {
        QTest::addColumn<int>("outcome");
        QTest::addColumn<bool>("canRestore");
        QTest::addColumn<int>("expected");
        QTest::addColumn<bool>("persisted");
        using Result = policy::PublicationResult;
        using Status = PolicyOperations::Status;
        QTest::newRow("confirmed") << int(Result::Applied) << true << int(Status::Applied) << true;
        QTest::newRow("unconfirmed") << int(Result::Pending) << true << int(Status::Pending) << true;
        QTest::newRow("rejected") << int(Result::Rejected) << true << int(Status::Rejected) << false;
        QTest::newRow("concurrent-write") << int(Result::Rejected) << false << int(Status::Pending) << false;
    }

    void publishesCommittedPolicyAndOnlyRestoresConfirmedRejection() {
        QFETCH(int, outcome);
        QFETCH(bool, canRestore);
        QFETCH(int, expected);
        QFETCH(bool, persisted);
        Store store;
        store.canRestore = canRestore;
        auto kernel = std::make_shared<Kernel>(store);
        kernel->result = static_cast<policy::PublicationResult>(outcome);

        const auto result = PolicyOperations(store, kernel).add({input});
        QCOMPARE(int(result.status), expected);
        QCOMPARE(result.persisted, persisted);
        QCOMPARE(result.rows.size(), persisted ? 1 : 0);
        QVERIFY(kernel->publishedWhileLocked);
        QCOMPARE(kernel->sent.size(), std::size_t(1));
        QCOMPARE(kernel->sent.front().id.value, 7);
        QCOMPARE(kernel->sent.front().priority.value, 4);
        QCOMPARE(kernel->sent.front().match, input.match);
        QCOMPARE(store.restoredWhileLocked, kernel->result == policy::PublicationResult::Rejected);
        QVERIFY(!store.locked);
    }
};

QTEST_GUILESS_MAIN(PolicyContextTest)
#include "test_policy_context.moc"
