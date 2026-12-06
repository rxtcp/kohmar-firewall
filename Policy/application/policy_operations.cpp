#include "policy_operations.h"

#include <QMap>
#include <QObject>
#include <QSet>
#include <algorithm>
#include <chrono>
#include <utility>

namespace {
using Status = PolicyOperations::Status;
using ChangeError = policy::RuleChangeError;
using Stage = policy::PublicationStage;
using Reason = policy::PublicationReason;

constexpr policy::PublicationIssue storageUnavailable{Stage::Storage, Reason::StorageUnavailable};
constexpr policy::PublicationIssue storageBusy{Stage::Storage, Reason::StorageBusy};
using namespace std::chrono_literals;

constexpr auto dnsOperationBudget = 3s;
constexpr auto dnsQueryBudget = 1000ms;
constexpr int dnsQueryLimit = 8;

int dnsRemaining(const PolicyNameResolver &resolver, PolicyNameResolver::Clock::time_point deadline) {
  const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - resolver.now());
  return int(std::min(remaining, dnsQueryBudget).count());
}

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

PolicyNameResolver::Answers PolicyNameResolver::resolveNames(const QStringList &names,
                                                             QStringList *schedule) const {
  QStringList canonical;
  QSet<QString> unseen;
  for (const auto &name : names) {
    const auto key = policy::DnsEndpoint::canonicalName(name);
    if (!unseen.contains(key)) {
      unseen.insert(key);
      canonical.append(key);
    }
  }
  QStringList order;
  if (schedule) {
    for (const auto &name : *schedule) {
      if (unseen.remove(name))
        order.append(name);
    }
  }
  for (const auto &name : canonical) {
    if (unseen.remove(name))
      order.append(name);
  }

  const auto deadline = now() + dnsOperationBudget;
  Answers answers;
  int attempted = 0;
  for (const auto &name : order) {
    const int milliseconds = dnsRemaining(*this, deadline);
    if (milliseconds <= 0 || attempted == dnsQueryLimit)
      break;
    auto answer = lookupIpv4(name, milliseconds);
    if (answer.deferred)
      break;
    ++attempted;
    answers.insert(name, std::move(answer.addresses));
  }
  if (schedule) {
    std::rotate(order.begin(), order.begin() + attempted, order.end());
    *schedule = std::move(order);
  }
  return answers;
}

PolicyNameResolver::Refresh PolicyOperations::nameRefresh(bool enabled, bool periodic) const {
  if (!enabled || !resolver)
    return {};
  if (!periodic)
    return [names = resolver](const auto &hosts) { return names->resolveNames(hosts); };
  return [names = resolver, schedule = refreshSchedule](const auto &hosts) {
    std::unique_lock lock(schedule->mutex, std::try_to_lock);
    return lock.owns_lock() ? names->resolveNames(hosts, &schedule->names) : PolicyNameResolver::Answers{};
  };
}

PolicyOperations::ChangeResult PolicyOperations::changeSavedRules(const policy::PolicyChange &change) const {
  auto result = store.commit(change, hasKernel());
  if (const auto *error = std::get_if<ChangeError>(&result)) {
    ChangeResult rejected{Status::Rejected, false, {}, *error};
    if (*error == ChangeError::Storage || *error == ChangeError::StorageBusy)
      rejected.issue = *error == ChangeError::StorageBusy ? storageBusy : storageUnavailable;
    return rejected;
  }
  auto &committed = std::get<std::unique_ptr<PolicyStore::CommittedChange>>(result);
  if (!kernel)
    return {Status::SavedLocally, true, committed->takeRules(), {}, {}, committed->snapshot()};

  // The committed snapshot survives uncertainty. Reconciliation can send it again from SQLite.
  const auto publication = kernel->publishSavedPolicy(committed->snapshot());
  const auto status = policyStatus(publication.status);
  if (status == Status::Rejected) {
    if (committed->restore())
      return {Status::Rejected, false, {}, {}, publication.issue};
    return {
        Status::Pending, false, {}, {}, policy::PublicationIssue{Stage::Restore, Reason::ConcurrentChange}};
  }
  return {status, true, committed->takeRules(), {}, publication.issue, committed->snapshot()};
}

PolicyOperations::SavedPolicy PolicyOperations::readSaved(bool refreshNames) const {
  auto saved = store.read(nameRefresh(refreshNames, true));
  if (!saved)
    return {{}, {}, {}, Status::Rejected, storageUnavailable};
  return {std::move(saved->rules), std::move(saved->inactive), std::move(saved->snapshot),
          Status::SavedLocally};
}

PolicyOperations::SavedPolicy PolicyOperations::synchronize(bool refreshNames) const {
  auto saved = store.read(nameRefresh(refreshNames, true));
  if (!saved)
    return {{}, {}, {}, Status::Rejected, storageUnavailable};
  const auto publication = kernel ? std::optional{kernel->publishSavedPolicy(saved->snapshot)} : std::nullopt;
  return {std::move(saved->rules), std::move(saved->inactive), std::move(saved->snapshot),
          publication ? policyStatus(publication->status) : Status::SavedLocally,
          publication ? publication->issue : std::nullopt};
}

PolicyOperations::PreparedRules
PolicyOperations::prepareCreation(const QList<policy::CreateRule> &rules) const {
  using Endpoint = std::optional<std::uint32_t>;
  using Endpoints = std::variant<QList<Endpoint>, ChangeError>;
  QMap<QString, QList<Endpoint>> answers;
  const auto deadline = (resolver ? resolver->now() : PolicyNameResolver::Clock::now()) + dnsOperationBudget;
  const auto addresses = [&](const QString &name, Endpoint address, ChangeError unavailable,
                             ChangeError empty) -> Endpoints {
    if (address || !policy::DnsEndpoint::isName(name))
      return QList<Endpoint>{address};

    const auto key = policy::DnsEndpoint::canonicalName(name);
    auto answer = answers.constFind(key);
    if (answer != answers.cend())
      return answer.value();
    if (!resolver)
      return unavailable;
    const int milliseconds = dnsRemaining(*resolver, deadline);
    if (milliseconds <= 0 || answers.size() >= dnsQueryLimit)
      return ChangeError::DnsBudgetExceeded;
    const auto resolved = resolver->lookupIpv4(key, milliseconds);
    if (resolver->now() >= deadline)
      return ChangeError::DnsBudgetExceeded;
    if (resolved.deferred)
      return ChangeError::DnsBusy;
    if (!resolved.addresses)
      return unavailable;
    if (resolved.addresses->isEmpty())
      return empty;

    QList<Endpoint> result;
    QSet<std::uint32_t> seen;
    for (const auto ip : *resolved.addresses) {
      if (!seen.contains(ip)) {
        seen.insert(ip);
        result.append(ip);
      }
    }
    answers.insert(key, result);
    return result;
  };

  QList<policy::CreateRule> prepared;
  for (const auto &rule : rules) {
    if (!rule.match.valid())
      return ChangeError::InvalidRule;
    const auto source = addresses(rule.sourceName, rule.match.source, ChangeError::SourceLookupFailed,
                                  ChangeError::SourceHasNoAddress);
    if (const auto *error = std::get_if<ChangeError>(&source))
      return *error;
    const auto destination =
        addresses(rule.destinationName, rule.match.destination, ChangeError::DestinationLookupFailed,
                  ChangeError::DestinationHasNoAddress);
    if (const auto *error = std::get_if<ChangeError>(&destination))
      return *error;
    const auto &sources = std::get<QList<Endpoint>>(source);
    const auto &destinations = std::get<QList<Endpoint>>(destination);
    if (sources.size() > (policy::SavedPolicy::ruleLimit - prepared.size()) / destinations.size())
      return ChangeError::RuleLimit;
    for (const auto sourceAddress : sources) {
      for (const auto destinationAddress : destinations) {
        auto resolved = rule;
        resolved.match.source = sourceAddress;
        resolved.match.destination = destinationAddress;
        prepared.append(std::move(resolved));
      }
    }
  }
  return prepared;
}

PolicyOperations::ChangeResult PolicyOperations::execute(policy::PolicyChange change) const {
  const auto apply = [this, &change]() -> ChangeResult {
    if (const auto *rules = std::get_if<QList<policy::CreateRule>>(&change)) {
      auto prepared = prepareCreation(*rules);
      if (const auto *error = std::get_if<ChangeError>(&prepared))
        return {Status::Rejected, false, {}, *error};
      return changeSavedRules(std::move(std::get<QList<policy::CreateRule>>(prepared)));
    }
    return changeSavedRules(change);
  };
  return runMutation ? runMutation(apply) : apply();
}

PolicyOperations::ChangeResult PolicyOperations::add(QList<policy::CreateRule> rules) const {
  return execute(std::move(rules));
}

PolicyOperations::ChangeResult PolicyOperations::edit(policy::EditRule rule) const {
  return execute(std::move(rule));
}

PolicyOperations::ChangeResult PolicyOperations::remove(policy::RemoveRule rule) const {
  return execute(std::move(rule));
}

PolicyOperations::FirewallView PolicyOperations::inspect(std::optional<bool> enableFiltering) const {
  FirewallView result;
  if (!kernel)
    return result;
  if (enableFiltering)
    result.change = policyStatus(kernel->setFiltering(*enableFiltering));
  auto observed = kernel->inspectSavedPolicy();
  result.state = std::move(observed.state);
  result.saved = std::move(observed.saved);
  return result;
}

bool PolicyOperations::validateDatabase(const QString &path, bool refreshNames) const {
  return store.validate(path, nameRefresh(refreshNames));
}

PolicyOperations::BootResult PolicyOperations::loadAtStartup(
    const QString &path,
    const std::function<policy::PublicationReport(const policy::SavedPolicy &)> &publish) const {
  const auto saved = store.readForBoot(path, nameRefresh(true));
  if (const auto *error = std::get_if<PolicyStore::BootError>(&saved)) {
    if (*error == PolicyStore::BootError::LockFailed)
      return {BootStatus::LockFailed, storageBusy};
    return {BootStatus::InvalidDatabase, storageUnavailable};
  }

  const auto result = publish(std::get<std::unique_ptr<PolicyStore::Snapshot>>(saved)->snapshot);
  switch (result.status) {
  case policy::PublicationResult::Applied:
    return {BootStatus::Applied};
  case policy::PublicationResult::Rejected:
    return {BootStatus::Rejected, result.issue};
  case policy::PublicationResult::Pending:
    return {BootStatus::Pending, result.issue};
  }
  return {BootStatus::Rejected};
}

QString PolicyOperations::publicationMessage(const policy::PublicationIssue &issue) {
  switch (issue.reason) {
  case Reason::StorageUnavailable:
    return QObject::tr("The saved policy database could not be read or written.");
  case Reason::StorageBusy:
    return QObject::tr("The saved policy database is in use.");
  case Reason::InvalidSnapshot:
    return QObject::tr("The saved policy exceeds the kernel rule limit.");
  case Reason::TransportUnavailable:
    return QObject::tr("The Netlink transport is unavailable.");
  case Reason::KernelRejected:
    return QObject::tr("The kernel rejected the saved firewall policy.");
  case Reason::UnconfirmedSnapshot:
    return QObject::tr("The kernel did not confirm the requested policy snapshot.");
  case Reason::OwnerChanged:
    return QObject::tr("The kernel policy belongs to another connection.");
  case Reason::DeadlineExceeded:
    return QObject::tr("The Netlink exchange exceeded its time limit.");
  case Reason::ConcurrentChange:
    return QObject::tr("The saved policy changed while restoring it and requires synchronization.");
  }
  return {};
}
