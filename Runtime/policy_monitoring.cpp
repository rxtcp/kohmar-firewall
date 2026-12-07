#include "policy_monitoring.h"
#include "../Policy/application/automatic_rules.h"

#include <QFileInfo>
#include <QScopeGuard>
#include <algorithm>
#include <utility>

namespace {
using Status = PolicyOperations::Status;
using Clock = AdsApplication::PolicySynchronization::Clock;
constexpr int firstRetryMs = 3000;
constexpr int longestRetryMs = 30000;

class PolicyChangeNotification final : public QObject {
  Q_OBJECT

public:
  PolicyChangeNotification(QObject &client, AdsApplication::PolicyCompletion complete) {
    connect(this, &PolicyChangeNotification::ready, &client,
            [result = result, complete = std::move(complete)] { complete(*result); });
  }

  void deliver(std::optional<PolicyOperations::ChangeResult> change) {
    *result = std::move(change);
    emit ready();
  }

signals:
  void ready();

private:
  // The queued connection owns the result even after this notifier is destroyed.
  std::shared_ptr<std::optional<PolicyOperations::ChangeResult>> result =
      std::make_shared<std::optional<PolicyOperations::ChangeResult>>();
};
}

PolicyMonitoring::PolicyMonitoring(AdsApplication &application, PolicyOperations &policy,
                                   AutomaticRules &automaticRules, QString databasePath)
    : application(application), policy(policy), automaticRules(automaticRules),
      databasePath(std::move(databasePath)) {
  reconcileTimer.setInterval(3000);
  dnsTimer.setInterval(60000);
  retryTimer.setSingleShot(true);
  QObject::connect(&dnsTimer, &QTimer::timeout, &application, [this] { synchronizePolicy(true); });
  QObject::connect(&retryTimer, &QTimer::timeout, &application, [this] {
    {
      std::lock_guard lock(activityMutex);
      state.nextAttempt.reset();
    }
    if (refreshActive())
      scheduleRetry();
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
    state.nextAttempt.reset();
  }
  reconcileTimer.stop();
  dnsTimer.stop();
  retryTimer.stop();
}

void PolicyMonitoring::wait() {
  policyRefresh.wait();
  firewallRefresh.wait();
  policyWrite.wait();
  std::unique_lock lock(activityMutex);
  activityChanged.wait(lock, [this] { return activeOperation != Operation::Mutation; });
  activeOperation = Operation::Idle;
}

bool PolicyMonitoring::refreshActive() const {
  std::lock_guard lock(activityMutex);
  return activeOperation != Operation::Idle;
}

AdsApplication::PolicySynchronization PolicyMonitoring::synchronization() const {
  std::lock_guard lock(activityMutex);
  return state;
}

void PolicyMonitoring::recordPublication(Status status, const std::optional<policy::SavedPolicy> &desired,
                                         const std::optional<policy::PublicationIssue> &issue) {
  std::lock_guard lock(activityMutex);
  if (desired)
    state.desired = desired;
  if (status == Status::Applied && desired) {
    state.lastConfirmed = desired;
    state.confirmedAt = Clock::now();
  }
  state.issue = issue;
}

bool PolicyMonitoring::begin(Operation operation) {
  std::unique_lock lock(activityMutex);
  if (stopped || activeOperation != Operation::Idle)
    return false;
  activeOperation = operation;
  operationStarted = Clock::now();
  const bool mutation = operation == Operation::Mutation || operation == Operation::SubmittedMutation;
  const bool immediate = !mutation && QThread::currentThread() == application.thread();
  if (immediate)
    lock.unlock();
  notifyActivity(immediate ? Qt::DirectConnection : Qt::QueuedConnection);
  return true;
}

void PolicyMonitoring::finish(std::optional<bool> pending) {
  std::unique_lock lock(activityMutex);
  const bool mutation =
      activeOperation == Operation::Mutation || activeOperation == Operation::SubmittedMutation;
  const bool immediate = !mutation && QThread::currentThread() == application.thread();
  if (activeOperation == Operation::Refresh || mutation)
    state.lastOperationDuration =
        std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - operationStarted);
  if (pending) {
    if (*pending && policyPending && activeOperation == Operation::Refresh)
      retryDelay = std::min(retryDelay * 2, longestRetryMs);
    else
      retryDelay = firstRetryMs;
    policyPending = *pending;
    if (!policyPending)
      state.nextAttempt.reset();
  }
  activeOperation = Operation::Idle;
  activityChanged.notify_all();
  if (immediate)
    lock.unlock();
  notifyActivity(immediate ? Qt::DirectConnection : Qt::QueuedConnection);
}

void PolicyMonitoring::scheduleRetry() {
  std::lock_guard lock(activityMutex);
  if (stopped || !policyPending)
    return;
  state.nextAttempt = Clock::now() + std::chrono::milliseconds(retryDelay);
  retryTimer.start(retryDelay);
}

void PolicyMonitoring::notifyActivity(Qt::ConnectionType delivery) {
  QMetaObject::invokeMethod(
      &application,
      [this] {
        bool pending, active;
        int delay;
        {
          std::lock_guard lock(activityMutex);
          if (stopped)
            return;
          pending = policyPending;
          active = activeOperation != Operation::Idle;
          delay = retryDelay;
        }
        if (pending && (!retryTimer.isActive() || retryTimer.interval() != delay))
          scheduleRetry();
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
  recordPublication(result.status, result.desired, result.issue);
  if (result.status != Status::Rejected)
    pending = result.status == Status::Pending;
  return result;
}

bool PolicyMonitoring::submit(policy::PolicyChange change, QObject &client,
                              AdsApplication::PolicyCompletion complete) {
  if (policyWrite.running() || !begin(Operation::SubmittedMutation))
    return false;
  auto notification =
      complete ? std::make_shared<PolicyChangeNotification>(client, std::move(complete)) : nullptr;
  using Result = std::pair<PolicyOperations::ChangeResult, std::optional<PolicyOperations::SavedPolicy>>;
  policyWrite.start(
      &application,
      [this, operations = policy.withMutationRunner({}), change = std::move(change)]() mutable -> Result {
        auto result = operations.execute(std::move(change));
        recordPublication(result.status, result.desired, result.issue);
        std::optional<PolicyOperations::SavedPolicy> saved;
        if (result.status != Status::Rejected) {
          saved = operations.readSaved(false);
          if (saved->loaded()) {
            saved->status = result.status;
            saved->issue = result.issue;
          }
        }
        return {std::move(result), std::move(saved)};
      },
      [this, notification = std::move(notification)](std::optional<Result> result) {
        if (stopped)
          return;
        // Keep the write reserved while publishing its snapshot.
        if (result && result->second)
          emit application.savedPolicyUpdated(result->second);
        if (stopped)
          return;
        const auto pending = result && result->first.status != Status::Rejected
                                 ? std::optional{result->first.status == Status::Pending}
                                 : std::nullopt;
        finish(pending);
        if (result && result->second)
          refreshFirewallStatus();
        if (notification)
          notification->deliver(result ? std::optional{std::move(result->first)} : std::nullopt);
      });
  return true;
}

AdsApplication::InitialPolicy PolicyMonitoring::initialize() {
  AdsApplication::InitialPolicy initial;
  if (!begin(Operation::Refresh))
    return initial;
  std::optional<bool> pending;
  const auto release = qScopeGuard([&] { finish(pending); });
  if (stopped)
    return initial;
  if (policy.hasKernel() || QFileInfo::exists(databasePath))
    initial.saved = runResponsive([this] { return policy.synchronize(true); });
  recordPublication(initial.saved.status, initial.saved.desired, initial.saved.issue);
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
        if (result)
          recordPublication(result->status, result->desired, result->issue);
        emit application.savedPolicyUpdated(result);
        if (stopped)
          return;
        finish(result && result->loaded() ? std::optional{result->status != Status::Applied} : std::nullopt);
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

#include "policy_monitoring.moc"
