#include "policy_monitoring.h"
#include "../Common/ads_paths.h"

#include <QFileInfo>
#include <utility>

PolicyMonitoring::PolicyMonitoring(AdsApplication &application, PolicyOperations &policy,
                                   AutomaticRules &automaticRules)
    : application(application), policy(policy), automaticRules(automaticRules) {
  reconcileTimer.setInterval(3000);
  dnsTimer.setInterval(60000);
  QObject::connect(&dnsTimer, &QTimer::timeout, &application, [this] { synchronizePolicy(true); });
  QObject::connect(&reconcileTimer, &QTimer::timeout, &application, [this] {
    if (!canRefreshPolicy())
      return;
    if (policyPending)
      synchronizePolicy(false);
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
  stopped = true;
  reconcileTimer.stop();
  dnsTimer.stop();
}

void PolicyMonitoring::wait() {
  policyRefresh.wait();
  firewallRefresh.wait();
}

void PolicyMonitoring::setRefreshGuard(std::function<bool()> guard) { canRefresh = std::move(guard); }

AdsApplication::InitialPolicy PolicyMonitoring::initialize() {
  AdsApplication::InitialPolicy initial;
  if (policy.hasKernel() || QFileInfo::exists(AdsPaths::database()))
    initial.saved = runResponsive([this] { return policy.synchronize(true); });
  if (policy.hasKernel()) {
    policyPending = initial.saved.loaded() && initial.saved.status != PolicyOperations::Status::Applied;
    initial.automaticLoaded = automaticRules.loadInitial();
    initial.firewall = runResponsive([this] { return policy.inspect(); });
  }
  return initial;
}

bool PolicyMonitoring::canRefreshPolicy() const {
  return !stopped && policy.hasKernel() && !ruleOperation && (!canRefresh || canRefresh());
}

void PolicyMonitoring::synchronizePolicy(bool refreshNames) {
  if (!canRefreshPolicy())
    return;
  ruleOperation = true;
  emit application.policyRefreshActivity(true);
  policyRefresh.start(
      &application, [operations = policy, refreshNames] { return operations.synchronize(refreshNames); },
      [this](const std::optional<PolicyOperations::SavedPolicy> &result) {
        if (stopped)
          return;
        if (result && result->loaded())
          policyPending = result->status != PolicyOperations::Status::Applied;
        emit application.policyRefreshActivity(false);
        emit application.savedPolicyUpdated(result);
        refreshFirewallStatus();
        ruleOperation = false;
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
        if (queuedFirewallAction) {
          refreshFirewallStatus();
          return;
        }
        if (action)
          ruleOperation = false;
        emit application.firewallUpdated(inspection, action.has_value());
      });
}

bool PolicyMonitoring::setFiltering(bool enabled) {
  if (stopped || !policy.hasKernel() || ruleOperation)
    return false;
  ruleOperation = true;
  queuedFirewallAction = enabled;
  refreshFirewallStatus();
  return true;
}
