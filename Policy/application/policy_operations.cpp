#include "policy_operations.h"

#include <QMap>
#include <QSet>
#include <chrono>
#include <utility>

namespace {
using Status = PolicyOperations::Status;
using ChangeError = policy::RuleChangeError;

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

PolicyNameResolver::Answers PolicyNameResolver::resolveNames(const QStringList &names) const {
  using Clock = std::chrono::steady_clock;
  const auto deadline = Clock::now() + std::chrono::seconds(3);
  Answers answers;
  for (const auto &name : names) {
    if (Clock::now() >= deadline)
      break;
    if (!answers.contains(name))
      answers.insert(name, lookupIpv4(name));
  }
  return answers;
}

PolicyNameResolver::Refresh PolicyOperations::nameRefresh(bool enabled) const {
  if (!enabled || !resolver)
    return {};
  return [names = resolver](const auto &hosts) { return names->resolveNames(hosts); };
}

PolicyOperations::ChangeResult PolicyOperations::changeSavedRules(const policy::PolicyChange &change) const {
  auto result = store.commit(change, hasKernel());
  if (const auto *error = std::get_if<ChangeError>(&result))
    return {Status::Rejected, false, {}, *error};
  auto &committed = std::get<std::unique_ptr<PolicyStore::CommittedChange>>(result);

  // The committed snapshot survives uncertainty. Reconciliation can send it again from SQLite.
  const auto status =
      kernel ? policyStatus(kernel->publishSavedPolicy(committed->snapshot())) : Status::SavedLocally;
  if (status == Status::Rejected)
    return {committed->restore() ? Status::Rejected : Status::Pending, false, {}};
  return {status, true, committed->takeRules()};
}

PolicyOperations::SavedPolicy PolicyOperations::readSaved(bool refreshNames) const {
  auto saved = store.read(nameRefresh(refreshNames));
  if (!saved)
    return {};
  return {std::move(saved->rules), std::move(saved->inactive), std::move(saved->snapshot),
          Status::SavedLocally};
}

PolicyOperations::SavedPolicy PolicyOperations::synchronize(bool refreshNames) const {
  auto saved = store.read(nameRefresh(refreshNames));
  if (!saved)
    return {};
  const auto status =
      kernel ? policyStatus(kernel->publishSavedPolicy(saved->snapshot)) : Status::SavedLocally;
  return {std::move(saved->rules), std::move(saved->inactive), std::move(saved->snapshot), status};
}

PolicyOperations::PreparedRules
PolicyOperations::prepareCreation(const QList<policy::CreateRule> &rules) const {
  using Endpoint = std::optional<std::uint32_t>;
  QMap<QString, std::optional<QList<Endpoint>>> answers;
  const auto addresses = [&](const QString &name, Endpoint address) -> std::optional<QList<Endpoint>> {
    if (address || !policy::DnsEndpoint::isName(name))
      return QList<Endpoint>{address};

    const auto key = policy::DnsEndpoint::canonicalName(name);
    auto answer = answers.constFind(key);
    if (answer != answers.cend())
      return answer.value();
    const auto resolved = resolver ? resolver->lookupIpv4(key) : std::nullopt;
    if (!resolved) {
      answers.insert(key, std::nullopt);
      return std::nullopt;
    }

    QList<Endpoint> result;
    QSet<std::uint32_t> seen;
    for (const auto ip : *resolved) {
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
    const auto sources = addresses(rule.sourceName, rule.match.source);
    if (!sources || sources->isEmpty())
      return sources ? ChangeError::SourceHasNoAddress : ChangeError::SourceLookupFailed;
    const auto destinations = addresses(rule.destinationName, rule.match.destination);
    if (!destinations || destinations->isEmpty())
      return destinations ? ChangeError::DestinationHasNoAddress : ChangeError::DestinationLookupFailed;
    if (sources->size() > (policy::SavedPolicy::ruleLimit - prepared.size()) / destinations->size())
      return ChangeError::RuleLimit;
    for (const auto source : *sources) {
      for (const auto destination : *destinations) {
        auto resolved = rule;
        resolved.match.source = source;
        resolved.match.destination = destination;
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
  result.state = kernel->readFilterState();
  if (!result.state)
    return result;
  result.saved = kernel->readAppliedPolicy();
  return result;
}

bool PolicyOperations::validateDatabase(const QString &path, bool refreshNames) const {
  return store.validate(path, nameRefresh(refreshNames));
}

PolicyOperations::BootStatus PolicyOperations::loadAtStartup(
    const QString &path,
    const std::function<policy::PublicationResult(const policy::SavedPolicy &)> &publish) const {
  const auto saved = store.readForBoot(path, nameRefresh(true));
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
