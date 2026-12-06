#ifndef ADS_POLICY_OPERATIONS_H
#define ADS_POLICY_OPERATIONS_H

#include "policy_ports.h"

#include <functional>

class PolicyOperations {
public:
  enum class Status { Applied, Rejected, Pending, SavedLocally };

  struct ChangeResult {
    Status status;
    bool persisted;
    QList<policy::ResolvedRule> rows;
    std::optional<policy::RuleChangeError> error = std::nullopt;
  };

  struct SavedPolicy {
    QList<policy::ResolvedRule> rules;
    QList<policy::InactiveDnsSelector> inactive;
    std::optional<policy::SavedPolicy> desired;
    Status status = Status::Rejected;

    bool loaded() const { return desired.has_value(); }
  };

  struct FirewallView {
    std::optional<Status> change;
    std::optional<policy::FilterState> state;
    std::optional<policy::AppliedPolicy> saved;
  };

  enum class BootStatus { Applied, Rejected, Pending, LockFailed, InvalidDatabase };

  using PreparedRules = std::variant<QList<policy::CreateRule>, policy::RuleChangeError>;
  using Mutation = std::function<ChangeResult()>;
  using RunMutation = std::function<ChangeResult(const Mutation &)>;

  explicit PolicyOperations(const PolicyStore &store, std::shared_ptr<const PolicyKernel> kernel = {},
                            const PolicyNameResolver *resolver = nullptr, RunMutation runMutation = {})
      : store(store), kernel(std::move(kernel)), resolver(resolver), runMutation(std::move(runMutation)) {}

  bool hasKernel() const { return kernel != nullptr; }
  PreparedRules prepareCreation(const QList<policy::CreateRule> &rules) const;
  SavedPolicy readSaved(bool refreshNames) const;
  SavedPolicy synchronize(bool refreshNames) const;
  ChangeResult execute(policy::PolicyChange change) const;
  ChangeResult add(QList<policy::CreateRule> rules) const;
  ChangeResult edit(policy::EditRule rule) const;
  ChangeResult remove(policy::RemoveRule rule) const;
  FirewallView inspect(std::optional<bool> enableFiltering = std::nullopt) const;

  bool validateDatabase(const QString &path, bool refreshNames) const;
  BootStatus
  loadAtStartup(const QString &path,
                const std::function<policy::PublicationResult(const policy::SavedPolicy &)> &publish) const;

private:
  ChangeResult changeSavedRules(const policy::PolicyChange &change) const;
  PolicyNameResolver::Refresh nameRefresh(bool enabled) const;
  const PolicyStore &store;
  std::shared_ptr<const PolicyKernel> kernel;
  const PolicyNameResolver *resolver;
  RunMutation runMutation;
};

#endif
