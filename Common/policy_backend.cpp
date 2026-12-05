#include "policy_backend.h"

#include "dbmanager.h"
#include "netlinkmanager.h"

#include <QFileInfo>
#include <utility>

namespace {
std::optional<policy::ResolvedRule> readResolvedRule(const Rule &row) {
  const auto match = parseRuleMatch(row);
  if (!match)
    return std::nullopt;
  return policy::ResolvedRule{{{row.id_rule}, {row.priority}, *match}, row.host_name_src, row.host_name_dest};
}

class SqlitePolicyStore final : public PolicyStore {
  class Read final : public Snapshot {
  public:
    Read(DbManager::StoredPolicy saved, QList<policy::ResolvedRule> rules,
         QList<policy::InactiveDnsSelector> inactive)
        : Snapshot(std::move(rules), std::move(inactive), std::move(saved.snapshot)),
          writer(std::move(saved.writer)) {}

  private:
    std::unique_ptr<QLockFile> writer;
  };

  class Write final : public CommittedChange {
  public:
    Write(DbManager::CommittedChange change, QList<policy::ResolvedRule> rules)
        : change(std::move(change)), rules(std::move(rules)) {}
    const policy::SavedPolicy &snapshot() const override { return change.snapshot(); }
    QList<policy::ResolvedRule> takeRules() override { return std::move(rules); }
    bool restore() override { return change.restore(); }

  private:
    DbManager::CommittedChange change;
    QList<policy::ResolvedRule> rules;
  };

  static std::unique_ptr<Snapshot> readSnapshot(DbManager::StoredPolicy saved) {
    QList<policy::ResolvedRule> rules;
    QList<policy::InactiveDnsSelector> inactive;
    for (const auto &row : saved.rows) {
      if (row.id_rule) {
        const auto rule = readResolvedRule(row);
        if (!rule)
          return {};
        rules.append(*rule);
      } else {
        const auto selector = inactiveSelector(row);
        if (!selector)
          return {};
        inactive.append(*selector);
      }
    }
    return std::make_unique<Read>(std::move(saved), std::move(rules), std::move(inactive));
  }

public:
  std::unique_ptr<CommittedChange> commit(const policy::PolicyChange &request,
                                          bool keepPrevious) const override {
    using Change = policy::SavedRuleChange;
    QList<Rule> rules;
    Change action = Change::Add;
    if (const auto *add = std::get_if<QList<policy::CreateRule>>(&request)) {
      for (const auto &rule : *add) {
        if (!rule.match.valid())
          return {};
        rules.append(presentRule(rule));
      }
    } else if (const auto *edit = std::get_if<policy::EditRule>(&request)) {
      if (edit->id.value <= 0 || !edit->criteria.match.valid())
        return {};
      action = Change::Edit;
      auto rule = presentRule(edit->criteria);
      rule.id_rule = edit->id.value;
      rules.append(rule);
    } else {
      const auto &remove = std::get<policy::RemoveRule>(request);
      action = Change::Remove;
      if (const auto *id = std::get_if<policy::RuleId>(&remove)) {
        if (id->value <= 0)
          return {};
        Rule rule{};
        rule.id_rule = id->value;
        rules.append(rule);
      } else {
        rules.append(presentRule(std::get<policy::InactiveDnsSelector>(remove)));
      }
    }
    auto change = DbManager::commitChange(action, rules, keepPrevious);
    if (!change)
      return {};
    QList<policy::ResolvedRule> changed;
    if (action != Change::Remove) {
      for (const auto &row : change->takeRows()) {
        // DbManager validates the complete resolved snapshot before committing.
        changed.append(readResolvedRule(row).value());
      }
    }
    return std::make_unique<Write>(std::move(*change), std::move(changed));
  }

  std::unique_ptr<Snapshot> read(bool refreshNames) const override {
    auto saved = DbManager::readSavedPolicy(refreshNames);
    return saved ? readSnapshot(std::move(*saved)) : nullptr;
  }

  bool validate(const QString &path, bool refreshNames) const override {
    return DbManager::readBootPolicy(path, refreshNames).has_value();
  }

  BootRead readForBoot(const QString &path) const override {
    const QFileInfo database(path);
    auto writer = std::make_unique<QLockFile>(database.absoluteFilePath() + ".policy.lock");
    if (!writer->tryLock(0) && (database.isWritable() || writer->error() != QLockFile::PermissionError))
      return BootError::LockFailed;
    auto saved = DbManager::readBootPolicy(path, true);
    if (!saved)
      return BootError::InvalidDatabase;
    saved->writer = std::move(writer);
    auto snapshot = readSnapshot(std::move(*saved));
    if (!snapshot)
      return BootError::InvalidDatabase;
    return snapshot;
  }
};

class NetlinkPolicy final : public PolicyKernel {
public:
  explicit NetlinkPolicy(NetLinkManager &link) : link(link) {}

  policy::PublicationResult publishSavedPolicy(const policy::SavedPolicy &saved) const override {
    return link.publishSavedPolicy(saved);
  }
  policy::PublicationResult setFiltering(bool enabled) const override { return link.setFiltering(enabled); }
  std::optional<policy::FilterState> readFilterState() const override { return link.readFilterState(); }
  std::optional<policy::AppliedPolicy> readAppliedPolicy() const override { return link.readAppliedPolicy(); }
  std::optional<policy::AppliedPolicy> readAutomaticPolicy() const override {
    return link.readAutomaticPolicy();
  }
  policy::PublicationResult addAutomaticRule(const policy::AutomaticRule &rule) const override {
    return link.addAutomaticRule(rule);
  }
  policy::PublicationResult removeAutomaticRule(const policy::AutomaticRule &rule) const override {
    return link.removeAutomaticRule(rule);
  }
  bool clearAutomaticRules() const override { return link.clearAutomaticRules(); }

private:
  NetLinkManager &link;
};
} // namespace

const PolicyStore &sqlitePolicyStore() {
  static const SqlitePolicyStore store;
  return store;
}

std::shared_ptr<const PolicyKernel> bindPolicyKernel(NetLinkManager *link) {
  return link ? std::make_shared<NetlinkPolicy>(*link) : nullptr;
}
