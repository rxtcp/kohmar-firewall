#ifndef ADS_RUNTIME_POLICY_MONITORING_H
#define ADS_RUNTIME_POLICY_MONITORING_H

#include "application.h"
#include "../Common/utils/background_task.h"

#include <QTimer>
#include <condition_variable>
#include <mutex>

class AutomaticRules;

class PolicyMonitoring {
public:
  PolicyMonitoring(AdsApplication &application, PolicyOperations &policy, AutomaticRules &automaticRules);

  AdsApplication::InitialPolicy initialize();
  void start();
  void stopScheduling();
  void wait();

  bool refreshActive() const;
  PolicyOperations::ChangeResult mutate(const PolicyOperations::Mutation &mutation);
  void synchronizePolicy(bool refreshNames);
  void refreshFirewallStatus();
  bool setFiltering(bool enabled);

private:
  enum class Operation { Idle, Mutation, Refresh, FilterChange };

  bool begin(Operation operation);
  void finish(std::optional<bool> pending = std::nullopt);
  void notifyActivity(Qt::ConnectionType delivery);

  AdsApplication &application;
  PolicyOperations &policy;
  AutomaticRules &automaticRules;
  QTimer reconcileTimer;
  QTimer dnsTimer;
  QTimer retryTimer;
  BackgroundTask policyRefresh;
  BackgroundTask firewallRefresh;
  std::optional<bool> queuedFirewallAction;
  mutable std::mutex activityMutex;
  std::condition_variable activityChanged;
  Operation activeOperation = Operation::Idle;
  bool stopped = false;
  bool policyPending = false;
};

#endif
