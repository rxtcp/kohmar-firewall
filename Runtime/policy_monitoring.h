#ifndef ADS_RUNTIME_POLICY_MONITORING_H
#define ADS_RUNTIME_POLICY_MONITORING_H

#include "application.h"
#include "../Common/utils/background_task.h"

#include <QTimer>

class PolicyMonitoring {
public:
  PolicyMonitoring(AdsApplication &application, PolicyOperations &policy, AutomaticRules &automaticRules);

  AdsApplication::InitialPolicy initialize();
  void start();
  void stopScheduling();
  void wait();

  void setRefreshGuard(std::function<bool()> guard);
  bool refreshActive() const { return policyRefresh.running(); }
  void markPending() { policyPending = true; }
  void synchronizePolicy(bool refreshNames);
  void refreshFirewallStatus();
  bool setFiltering(bool enabled);

private:
  bool canRefreshPolicy() const;

  AdsApplication &application;
  PolicyOperations &policy;
  AutomaticRules &automaticRules;
  QTimer reconcileTimer;
  QTimer dnsTimer;
  BackgroundTask policyRefresh;
  BackgroundTask firewallRefresh;
  std::function<bool()> canRefresh;
  std::optional<bool> queuedFirewallAction;
  bool stopped = false;
  bool policyPending = false;
  bool ruleOperation = false;
};

#endif
