#include "policy_operations.h"

#include "../Common/dbmanager.h"

#include <QFileInfo>
#include <QLockFile>
#include <QScopeGuard>
#include <memory>
#include <utility>

namespace {
using Status = PolicyOperations::Status;

Status policyStatus(NetLinkManager::PolicyResult result) {
  switch (result) {
  case NetLinkManager::PolicyResult::Applied:
    return Status::Applied;
  case NetLinkManager::PolicyResult::Rejected:
    return Status::Rejected;
  case NetLinkManager::PolicyResult::Pending:
    return Status::Pending;
  }
  return Status::Rejected;
}

QList<Rule> copyRules(const QList<Rule *> &rules) {
  QList<Rule> result;
  result.reserve(rules.size());
  for (const auto *rule : rules)
    result.append(*rule);
  return result;
}
} // namespace

PolicyOperations::SavedPolicy PolicyOperations::readSaved(bool refreshNames) const {
  bool loaded = false;
  const std::unique_ptr<QList<Rule *>> rules(DbManager::getRulesFromDb(&loaded, refreshNames, true));
  const auto cleanup = qScopeGuard([&] { qDeleteAll(*rules); });
  return {copyRules(*rules), loaded, loaded ? Status::SavedLocally : Status::Rejected};
}

PolicyOperations::SavedPolicy PolicyOperations::synchronize(bool refreshNames) const {
  auto result = DbManager::synchronizePolicy(kernel, refreshNames);
  if (!result.loaded)
    return {};
  const auto status = result.publication ? policyStatus(*result.publication) : Status::SavedLocally;
  return {std::move(result.rules), true, status};
}

PolicyOperations::Status PolicyOperations::changeStatus(bool persisted, bool pending) const {
  if (pending)
    return Status::Pending;
  if (!persisted)
    return Status::Rejected;
  return kernel ? Status::Applied : Status::SavedLocally;
}

PolicyOperations::ChangeResult PolicyOperations::add(QList<Rule> rules) const {
  QList<Rule *> inputs;
  for (auto &rule : rules)
    inputs.append(&rule);
  bool pending = false;
  const bool persisted = DbManager::addRules(inputs, kernel, &pending);
  return {changeStatus(persisted, pending), persisted, persisted ? std::move(rules) : QList<Rule>{}};
}

PolicyOperations::ChangeResult PolicyOperations::edit(Rule rule) const {
  bool pending = false;
  const bool persisted = DbManager::updateInDb(&rule, kernel, &pending);
  return {changeStatus(persisted, pending), persisted, persisted ? QList<Rule>{rule} : QList<Rule>{}};
}

PolicyOperations::ChangeResult PolicyOperations::remove(const Rule &rule) const {
  bool pending = false;
  const bool persisted = DbManager::removeFromDb(rule, kernel, &pending);
  return {changeStatus(persisted, pending), persisted, {}};
}

PolicyOperations::Status PolicyOperations::removeAutomatic(const Rule &rule) const {
  return kernel ? policyStatus(kernel->removeAutomaticRule(rule)) : Status::SavedLocally;
}

std::optional<QList<Rule>> PolicyOperations::readAutomatic() const {
  QList<Rule *> rules;
  const auto cleanup = qScopeGuard([&] { qDeleteAll(rules); });
  if (!kernel || !kernel->getDynamicRulesFromKernel(&rules))
    return std::nullopt;
  return copyRules(rules);
}

PolicyOperations::FirewallView PolicyOperations::inspect(std::optional<bool> enableFiltering) const {
  FirewallView result;
  if (!kernel)
    return result;
  if (enableFiltering)
    result.change = policyStatus(kernel->setFiltering(*enableFiltering));
  AdsFirewallState status{};
  if (!kernel->getFirewallState(status))
    return result;
  result.state = status;
  QList<Rule *> rules;
  const auto cleanup = qScopeGuard([&] { qDeleteAll(rules); });
  if (kernel->getSavedRulesFromKernel(&rules))
    result.saved = copyRules(rules);
  return result;
}

bool PolicyOperations::validateDatabase(const QString &path, bool refreshNames) {
  QList<Rule> rules;
  return DbManager::loadBootPolicy(path, rules, refreshNames);
}

PolicyOperations::BootStatus PolicyOperations::loadAtStartup(const QString &path) {
  const QFileInfo database(path);
  QLockFile writer(database.absoluteFilePath() + ".policy.lock");
  if (!writer.tryLock(0) && (database.isWritable() || writer.error() != QLockFile::PermissionError))
    return BootStatus::LockFailed;
  QList<Rule> rules;
  if (!DbManager::loadBootPolicy(path, rules, true))
    return BootStatus::InvalidDatabase;

  NetLinkManager kernel;
  switch (kernel.replaceSavedRules(std::move(rules))) {
  case NetLinkManager::PolicyResult::Applied:
    return BootStatus::Applied;
  case NetLinkManager::PolicyResult::Rejected:
    return BootStatus::Rejected;
  case NetLinkManager::PolicyResult::Pending:
    return BootStatus::Pending;
  }
  return BootStatus::Rejected;
}
