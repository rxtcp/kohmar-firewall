#ifndef ADS_POLICY_PORTS_H
#define ADS_POLICY_PORTS_H

#include "../domain/automatic_rule_set.h"
#include "../domain/rule_commands.h"

#include <QMap>
#include <chrono>
#include <functional>
#include <memory>
#include <utility>
#include <variant>

class PolicyNameResolver {
public:
  using Clock = std::chrono::steady_clock;
  using Answers = QMap<QString, std::optional<QList<std::uint32_t>>>;
  using Refresh = std::function<Answers(const QStringList &)>;
  struct Lookup {
    std::optional<QList<std::uint32_t>> addresses;
    bool deferred = false;
  };

  virtual ~PolicyNameResolver() = default;
  virtual Clock::time_point now() const { return Clock::now(); }
  // An empty address list is authoritative. A deferred query used no resolver slot.
  virtual Lookup lookupIpv4(const QString &name, int milliseconds) const = 0;
  Answers resolveNames(const QStringList &names, QStringList *schedule = nullptr) const;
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
  virtual bool initialize(const QString &path) const = 0;
  virtual bool validate(const QString &path, const PolicyNameResolver::Refresh &refresh) const = 0;
  virtual BootRead readForBoot(const QString &path, const PolicyNameResolver::Refresh &refresh) const = 0;
};

class PolicyKernel {
public:
  virtual ~PolicyKernel() = default;
  virtual policy::PublicationReport publishSavedPolicy(const policy::SavedPolicy &saved) const = 0;
  virtual policy::PublicationResult setFiltering(bool enabled) const = 0;
  virtual policy::PolicyObservation inspectSavedPolicy() const = 0;
  virtual std::optional<policy::AppliedPolicy> readAutomaticPolicy() const = 0;
  virtual policy::PublicationResult addAutomaticRule(const policy::AutomaticRule &rule) const = 0;
  virtual policy::PublicationResult removeAutomaticRule(const policy::AutomaticRule &rule) const = 0;
  virtual bool clearAutomaticRules() const = 0;
};

#endif
