#ifndef ADS_RUNTIME_POLICY_MONITORING_H
#define ADS_RUNTIME_POLICY_MONITORING_H

#include "application.h"
#include "../Platform/qt/background_task.h"

#include <QTimer>
#include <condition_variable>
#include <mutex>

class AutomaticRules;

class PolicyMonitoring {
public:
  PolicyMonitoring(AdsApplication &application, PolicyOperations &policy, AutomaticRules &automaticRules,
                   QString databasePath);

  AdsApplication::InitialPolicy initialize();
  void start();
  void stopScheduling();
  void wait();

  bool refreshActive() const;
  AdsApplication::PolicySynchronization synchronization() const;
  PolicyOperations::ChangeResult mutate(const PolicyOperations::Mutation &mutation);
  bool submit(policy::PolicyChange change, QObject &client, AdsApplication::PolicyCompletion complete);
  void synchronizePolicy(bool refreshNames);
  void refreshFirewallStatus();
  bool setFiltering(bool enabled);

private:
  enum class Operation { Idle, Mutation, SubmittedMutation, Refresh, FilterChange };

  bool begin(Operation operation);
  void finish(std::optional<bool> pending = std::nullopt);
  void recordPublication(PolicyOperations::Status status, const std::optional<policy::SavedPolicy> &desired,
                         const std::optional<policy::PublicationIssue> &issue);
  void scheduleRetry();
  void notifyActivity(Qt::ConnectionType delivery);

  AdsApplication &application;
  PolicyOperations &policy;
  AutomaticRules &automaticRules;
  const QString databasePath;
  QTimer reconcileTimer;
  QTimer dnsTimer;
  QTimer retryTimer;
  BackgroundTask policyRefresh;
  BackgroundTask firewallRefresh;
  BackgroundTask policyWrite;
  std::optional<bool> queuedFirewallAction;
  mutable std::mutex activityMutex;
  std::condition_variable activityChanged;
  Operation activeOperation = Operation::Idle;
  AdsApplication::PolicySynchronization::Clock::time_point operationStarted;
  bool stopped = false;
  bool policyPending = false;
  int retryDelay = 3000;
  AdsApplication::PolicySynchronization state;
};

#endif
