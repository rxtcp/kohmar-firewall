#include "policy_monitoring.h"
#include "../Common/ads_paths.h"
#include "../Policy/application/automatic_rules.h"

#include <QFileInfo>
#include <QScopeGuard>
#include <utility>

namespace {
using Status = PolicyOperations::Status;
}

PolicyMonitoring::PolicyMonitoring(AdsApplication &application, PolicyOperations &policy,
                                   AutomaticRules &automaticRules)
    : application(application), policy(policy), automaticRules(automaticRules) {
  reconcileTimer.setInterval(3000);
  dnsTimer.setInterval(60000);
  retryTimer.setInterval(3000);
  retryTimer.setSingleShot(true);
  QObject::connect(&dnsTimer, &QTimer::timeout, &application, [this] { synchronizePolicy(true); });
  QObject::connect(&retryTimer, &QTimer::timeout, &application, [this] {
    if (refreshActive())
      retryTimer.start();
    else
      synchronizePolicy(false);
  });
  QObject::connect(&reconcileTimer, &QTimer::timeout, &application, [this] {
    // The Netlink transport serializes reads with publication. Read status even while a retry is pending.
    this->automaticRules.refresh();
    refreshFirewallStatus();
  });
}

void PolicyMonitoring::start() {
  if (policy.hasKernel()) {
    reconcileTimer.start();
    dnsTimer.start();
  }
}

void PolicyMonitoring::stopScheduling() {
  {
    std::lock_guard lock(activityMutex);
    stopped = true;
  }
  reconcileTimer.stop();
  dnsTimer.stop();
  retryTimer.stop();
}

void PolicyMonitoring::wait() {
  policyRefresh.wait();
  firewallRefresh.wait();
  std::unique_lock lock(activityMutex);
  activityChanged.wait(lock, [this] { return activeOperation != Operation::Mutation; });
  activeOperation = Operation::Idle;
}

bool PolicyMonitoring::refreshActive() const {
  std::lock_guard lock(activityMutex);
  return activeOperation != Operation::Idle;
}

bool PolicyMonitoring::begin(Operation operation) {
  std::unique_lock lock(activityMutex);
  if (stopped || activeOperation != Operation::Idle)
    return false;
  activeOperation = operation;
  const bool immediate = operation != Operation::Mutation && QThread::currentThread() == application.thread();
  if (immediate)
    lock.unlock();
  notifyActivity(immediate ? Qt::DirectConnection : Qt::QueuedConnection);
  return true;
}

void PolicyMonitoring::finish(std::optional<bool> pending) {
  std::unique_lock lock(activityMutex);
  const bool immediate =
      activeOperation != Operation::Mutation && QThread::currentThread() == application.thread();
  if (pending)
    policyPending = *pending;
  activeOperation = Operation::Idle;
  activityChanged.notify_all();
  if (immediate)
    lock.unlock();
  notifyActivity(immediate ? Qt::DirectConnection : Qt::QueuedConnection);
}

void PolicyMonitoring::notifyActivity(Qt::ConnectionType delivery) {
  QMetaObject::invokeMethod(
      &application,
      [this] {
        if (stopped)
          return;
        bool pending, active;
        {
          std::lock_guard lock(activityMutex);
          pending = policyPending;
          active = activeOperation != Operation::Idle;
        }
        if (pending && !retryTimer.isActive())
          retryTimer.start();
        else if (!pending)
          retryTimer.stop();
        emit application.policyRefreshActivity(active);
      },
      delivery);
}

PolicyOperations::ChangeResult PolicyMonitoring::mutate(const PolicyOperations::Mutation &mutation) {
  if (!begin(Operation::Mutation))
    return {Status::Rejected, false, {}, policy::RuleChangeError::Busy};
  std::optional<bool> pending;
  const auto release = qScopeGuard([&] { finish(pending); });
  const auto result = mutation();
  if (result.status != Status::Rejected)
    pending = result.status == Status::Pending;
  return result;
}

AdsApplication::InitialPolicy PolicyMonitoring::initialize() {
  AdsApplication::InitialPolicy initial;
  if (!begin(Operation::Refresh))
    return initial;
  std::optional<bool> pending;
  const auto release = qScopeGuard([&] { finish(pending); });
  if (stopped)
    return initial;
  if (policy.hasKernel() || QFileInfo::exists(AdsPaths::database()))
    initial.saved = runResponsive([this] { return policy.synchronize(true); });
  if (policy.hasKernel()) {
    pending = initial.saved.loaded() && initial.saved.status != Status::Applied;
    initial.automaticLoaded = automaticRules.loadInitial();
    initial.firewall = runResponsive([this] { return policy.inspect(); });
  }
  return initial;
}

void PolicyMonitoring::synchronizePolicy(bool refreshNames) {
  if (!policy.hasKernel() || !begin(Operation::Refresh))
    return;
  if (stopped) {
    finish();
    return;
  }
  policyRefresh.start(
      &application, [operations = policy, refreshNames] { return operations.synchronize(refreshNames); },
      [this](const std::optional<PolicyOperations::SavedPolicy> &result) {
        if (stopped)
          return;
        finish(result && result->loaded() ? std::optional{result->status != Status::Applied} : std::nullopt);
        emit application.savedPolicyUpdated(result);
        refreshFirewallStatus();
        emit application.savedPolicyRefreshed();
      });
}

void PolicyMonitoring::refreshFirewallStatus() {
  if (stopped || !policy.hasKernel() || firewallRefresh.running())
    return;
  const auto action = std::exchange(queuedFirewallAction, std::nullopt);
  firewallRefresh.start(
      &application, [operations = policy, action] { return operations.inspect(action); },
      [this, action](const std::optional<PolicyOperations::FirewallView> &inspection) {
        if (stopped)
          return;
        if (action)
          finish();
        if (queuedFirewallAction) {
          refreshFirewallStatus();
          return;
        }
        emit application.firewallUpdated(inspection, action.has_value());
      });
}

bool PolicyMonitoring::setFiltering(bool enabled) {
  if (!policy.hasKernel() || !begin(Operation::FilterChange))
    return false;
  if (stopped) {
    finish();
    return false;
  }
  queuedFirewallAction = enabled;
  refreshFirewallStatus();
  return true;
}
