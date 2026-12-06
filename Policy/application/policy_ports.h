#ifndef ADS_POLICY_PORTS_H
#define ADS_POLICY_PORTS_H

#include "../domain/automatic_rule_set.h"
#include "../domain/rule_commands.h"

#include <QMap>
#include <functional>
#include <memory>
#include <utility>
#include <variant>

class PolicyNameResolver {
public:
  using Answers = QMap<QString, std::optional<QList<std::uint32_t>>>;
  using Refresh = std::function<Answers(const QStringList &)>;

  virtual ~PolicyNameResolver() = default;
  // No result indicates a temporary failure. An empty answer is authoritative.
  virtual std::optional<QList<std::uint32_t>> lookupIpv4(const QString &name) const = 0;
  Answers resolveNames(const QStringList &names) const;
};

class PolicyStore {
public:
  struct Snapshot {
    Snapshot(QList<policy::ResolvedRule> rules, QList<policy::InactiveDnsSelector> inactive,
             policy::SavedPolicy snapshot)
        : rules(std::move(rules)), inactive(std::move(inactive)), snapshot(std::move(snapshot)) {}
    virtual ~Snapshot() = default;
    QList<policy::ResolvedRule> rules;
    QList<policy::InactiveDnsSelector> inactive;
    policy::SavedPolicy snapshot;
  };

  class CommittedChange {
  public:
    virtual ~CommittedChange() = default;
    virtual const policy::SavedPolicy &snapshot() const = 0;
    virtual QList<policy::ResolvedRule> takeRules() = 0;
    virtual bool restore() = 0;
  };

  enum class BootError { LockFailed, InvalidDatabase };
  using BootRead = std::variant<std::unique_ptr<Snapshot>, BootError>;
  using Commit = std::variant<std::unique_ptr<CommittedChange>, policy::RuleChangeError>;

  virtual ~PolicyStore() = default;
  // Keep the write lock until publication finishes or restoration is decided.
  virtual Commit commit(const policy::PolicyChange &change, bool keepPrevious) const = 0;
  virtual std::unique_ptr<Snapshot> read(const PolicyNameResolver::Refresh &refresh) const = 0;
  virtual bool validate(const QString &path, const PolicyNameResolver::Refresh &refresh) const = 0;
  virtual BootRead readForBoot(const QString &path, const PolicyNameResolver::Refresh &refresh) const = 0;
};

class PolicyKernel {
public:
  virtual ~PolicyKernel() = default;
  virtual policy::PublicationResult publishSavedPolicy(const policy::SavedPolicy &saved) const = 0;
  virtual policy::PublicationResult setFiltering(bool enabled) const = 0;
  virtual std::optional<policy::FilterState> readFilterState() const = 0;
  virtual std::optional<policy::AppliedPolicy> readAppliedPolicy() const = 0;
  virtual std::optional<policy::AppliedPolicy> readAutomaticPolicy() const = 0;
  virtual policy::PublicationResult addAutomaticRule(const policy::AutomaticRule &rule) const = 0;
  virtual policy::PublicationResult removeAutomaticRule(const policy::AutomaticRule &rule) const = 0;
  virtual bool clearAutomaticRules() const = 0;
};

#endif
