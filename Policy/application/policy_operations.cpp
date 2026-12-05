#include "policy_operations.h"

#include <utility>

namespace {
using Status = PolicyOperations::Status;

Status policyStatus(policy::PublicationResult result) {
  switch (result) {
  case policy::PublicationResult::Applied:
    return Status::Applied;
  case policy::PublicationResult::Rejected:
    return Status::Rejected;
  case policy::PublicationResult::Pending:
    return Status::Pending;
  }
  return Status::Rejected;
}
} // namespace

PolicyOperations::ChangeResult PolicyOperations::changeSavedRules(const policy::PolicyChange &change) const {
  auto committed = store.commit(change, hasKernel());
  if (!committed)
    return {Status::Rejected, false, {}};

  // The committed snapshot survives uncertainty. Reconciliation can send it again from SQLite.
  const auto status =
      kernel ? policyStatus(kernel->publishSavedPolicy(committed->snapshot())) : Status::SavedLocally;
  if (status == Status::Rejected)
    return {committed->restore() ? Status::Rejected : Status::Pending, false, {}};
  return {status, true, committed->takeRules()};
}

PolicyOperations::SavedPolicy PolicyOperations::readSaved(bool refreshNames) const {
  auto saved = store.read(refreshNames);
  if (!saved)
    return {};
  return {std::move(saved->rules), std::move(saved->inactive), std::move(saved->snapshot),
          Status::SavedLocally};
}

PolicyOperations::SavedPolicy PolicyOperations::synchronize(bool refreshNames) const {
  auto saved = store.read(refreshNames);
  if (!saved)
    return {};
  const auto status =
      kernel ? policyStatus(kernel->publishSavedPolicy(saved->snapshot)) : Status::SavedLocally;
  return {std::move(saved->rules), std::move(saved->inactive), std::move(saved->snapshot), status};
}

PolicyOperations::ChangeResult PolicyOperations::add(QList<policy::CreateRule> rules) const {
  return changeSavedRules(std::move(rules));
}

PolicyOperations::ChangeResult PolicyOperations::edit(policy::EditRule rule) const {
  return changeSavedRules(std::move(rule));
}

PolicyOperations::ChangeResult PolicyOperations::remove(policy::RemoveRule rule) const {
  return changeSavedRules(std::move(rule));
}

PolicyOperations::FirewallView PolicyOperations::inspect(std::optional<bool> enableFiltering) const {
  FirewallView result;
  if (!kernel)
    return result;
  if (enableFiltering)
    result.change = policyStatus(kernel->setFiltering(*enableFiltering));
  result.state = kernel->readFilterState();
  if (!result.state)
    return result;
  result.saved = kernel->readAppliedPolicy();
  return result;
}

bool PolicyOperations::validateDatabase(const QString &path, bool refreshNames) const {
  return store.validate(path, refreshNames);
}

PolicyOperations::BootStatus PolicyOperations::loadAtStartup(
    const QString &path,
    const std::function<policy::PublicationResult(const policy::SavedPolicy &)> &publish) const {
  const auto saved = store.readForBoot(path);
  if (const auto *error = std::get_if<PolicyStore::BootError>(&saved))
    return *error == PolicyStore::BootError::LockFailed ? BootStatus::LockFailed
                                                        : BootStatus::InvalidDatabase;

  switch (publish(std::get<std::unique_ptr<PolicyStore::Snapshot>>(saved)->snapshot)) {
  case policy::PublicationResult::Applied:
    return BootStatus::Applied;
  case policy::PublicationResult::Rejected:
    return BootStatus::Rejected;
  case policy::PublicationResult::Pending:
    return BootStatus::Pending;
  }
  return BootStatus::Rejected;
}
