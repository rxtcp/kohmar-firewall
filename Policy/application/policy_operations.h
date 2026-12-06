#ifndef ADS_POLICY_OPERATIONS_H
#define ADS_POLICY_OPERATIONS_H

#include "policy_ports.h"

#include <functional>
#include <mutex>

class PolicyOperations {
public:
  enum class Status { Applied, Rejected, Pending, SavedLocally };

  struct ChangeResult {
    Status status;
    bool persisted;
    QList<policy::ResolvedRule> rows;
    std::optional<policy::RuleChangeError> error = std::nullopt;
    std::optional<policy::PublicationIssue> issue = std::nullopt;
    std::optional<policy::SavedPolicy> desired = std::nullopt;
  };

  struct SavedPolicy {
    QList<policy::ResolvedRule> rules;
    QList<policy::InactiveDnsSelector> inactive;
    std::optional<policy::SavedPolicy> desired;
    Status status = Status::Rejected;
    std::optional<policy::PublicationIssue> issue = std::nullopt;

    bool loaded() const { return desired.has_value(); }
  };

  struct FirewallView {
    std::optional<Status> change;
    std::optional<policy::FilterState> state;
    std::optional<policy::AppliedPolicy> saved;
  };

  enum class BootStatus { Applied, Rejected, Pending, LockFailed, InvalidDatabase };
  struct BootResult {
    BootStatus status;
    std::optional<policy::PublicationIssue> issue = std::nullopt;
  };

  using PreparedRules = std::variant<QList<policy::CreateRule>, policy::RuleChangeError>;
  using Mutation = std::function<ChangeResult()>;
  using RunMutation = std::function<ChangeResult(const Mutation &)>;

  explicit PolicyOperations(const PolicyStore &store, std::shared_ptr<const PolicyKernel> kernel = {},
                            const PolicyNameResolver *resolver = nullptr, RunMutation runMutation = {})
      : store(store), kernel(std::move(kernel)), resolver(resolver), runMutation(std::move(runMutation)) {}

  bool hasKernel() const { return kernel != nullptr; }
  PolicyOperations withMutationRunner(RunMutation runner) const {
    auto copy = *this;
    copy.runMutation = std::move(runner);
    return copy;
  }
  PreparedRules prepareCreation(const QList<policy::CreateRule> &rules) const;
  SavedPolicy readSaved(bool refreshNames) const;
  SavedPolicy synchronize(bool refreshNames) const;
  ChangeResult execute(policy::PolicyChange change) const;
  ChangeResult add(QList<policy::CreateRule> rules) const;
  ChangeResult edit(policy::EditRule rule) const;
  ChangeResult remove(policy::RemoveRule rule) const;
  FirewallView inspect(std::optional<bool> enableFiltering = std::nullopt) const;

  bool validateDatabase(const QString &path, bool refreshNames) const;
  BootResult
  loadAtStartup(const QString &path,
                const std::function<policy::PublicationReport(const policy::SavedPolicy &)> &publish) const;
  static QString publicationMessage(const policy::PublicationIssue &issue);

private:
  struct NameRefreshSchedule {
    std::mutex mutex;
    QStringList names;
  };

  ChangeResult changeSavedRules(const policy::PolicyChange &change) const;
  PolicyNameResolver::Refresh nameRefresh(bool enabled, bool periodic = false) const;
  const PolicyStore &store;
  std::shared_ptr<const PolicyKernel> kernel;
  const PolicyNameResolver *resolver;
  std::shared_ptr<NameRefreshSchedule> refreshSchedule = std::make_shared<NameRefreshSchedule>();
  RunMutation runMutation;
};

#endif
