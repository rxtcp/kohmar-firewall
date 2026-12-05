#ifndef ADS_POLICY_OPERATIONS_H
#define ADS_POLICY_OPERATIONS_H

#include "../Common/netlinkmanager.h"

#include <optional>

class PolicyOperations {
public:
  enum class Status { Applied, Rejected, Pending, SavedLocally };

  struct ChangeResult {
    Status status;
    bool persisted;
    QList<Rule> rows;
  };

  struct SavedPolicy {
    QList<Rule> rules;
    bool loaded = false;
    Status status = Status::Rejected;
  };

  struct FirewallView {
    std::optional<Status> change;
    std::optional<AdsFirewallState> state;
    std::optional<QList<Rule>> saved;
  };

  enum class BootStatus { Applied, Rejected, Pending, LockFailed, InvalidDatabase };

  explicit PolicyOperations(NetLinkManager *kernel) : kernel(kernel) {}

  bool hasKernel() const { return kernel != nullptr; }
  SavedPolicy readSaved(bool refreshNames) const;
  SavedPolicy synchronize(bool refreshNames) const;
  ChangeResult add(QList<Rule> rules) const;
  ChangeResult edit(Rule rule) const;
  ChangeResult remove(const Rule &rule) const;
  Status removeAutomatic(const Rule &rule) const;
  std::optional<QList<Rule>> readAutomatic() const;
  FirewallView inspect(std::optional<bool> enableFiltering = std::nullopt) const;

  static bool validateDatabase(const QString &path, bool refreshNames);
  static BootStatus loadAtStartup(const QString &path);

private:
  Status changeStatus(bool persisted, bool pending) const;
  NetLinkManager *kernel;
};

#endif
