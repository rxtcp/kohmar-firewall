#include "automatic_rules.h"

#include <utility>

namespace {
using Result = policy::PublicationResult;
} // namespace

AutomaticRules::AutomaticRules(std::shared_ptr<const PolicyKernel> kernel, QObject *parent)
    : AutomaticPolicy(parent), kernel(std::move(kernel)) {}

AutomaticRules::~AutomaticRules() { stop(); }

bool AutomaticRules::loadInitial() {
  if (!kernel || stopped)
    return false;
  auto initial = runResponsive([link = kernel] { return link->readAutomaticPolicy(); });
  if (!initial)
    return false;
  rules.reconcile(std::move(*initial));
  return true;
}

policy::AppliedPolicy AutomaticRules::installedRules() const { return rules.confirmed(); }

std::optional<policy::AutomaticRule> AutomaticRules::enqueue(const policy::RuleMatch &match, Origin origin) {
  if (!kernel || stopped)
    return std::nullopt;
  if (!match.valid()) {
    emit error(tr("Invalid automatic rule."));
    return std::nullopt;
  }
  const auto request = rules.request(match);
  if (!request) {
    emit error(tr("Automatic rule queue or ID limit reached."));
    return std::nullopt;
  }
  if (request->queued) {
    origins.emplace(request->rule.id.value, origin);
    startNext();
  }
  return request->rule;
}

void AutomaticRules::startNext() {
  if (stopped || revoking || refreshTask.running())
    return;
  const auto next = rules.beginNext();
  if (!next)
    return;
  submitted = true;
  worker.reset(QThread::create([this, rule = *next] { activeResult = kernel->addAutomaticRule(rule); }));
  connect(
      worker.get(), &QThread::finished, this,
      [this, id = next->id.value] {
        if (!revoking && rules.active() && rules.active()->id.value == id) {
          finishActive();
          startNext();
        }
      },
      Qt::QueuedConnection);
  worker->start();
}

void AutomaticRules::finishActive() {
  worker->wait();
  worker.reset();
  const auto result = activeResult;
  const auto rule = rules.complete(result);
  Q_ASSERT(rule);
  const auto id = rule->id.value;
  if (result != Result::Applied)
    emit error(tr("The kernel did not confirm automatic rule %1.").arg(-qint64(id)));
  if (result != Result::Rejected) {
    reportedRules.insert(id);
    emit ruleStatusChanged(*rule, origins.at(id), result == Result::Pending);
  }
  if (result != Result::Pending)
    origins.erase(id);
  if (result == Result::Applied)
    emit changed();
}

void AutomaticRules::clearRuleStatus(int id) {
  if (reportedRules.remove(id))
    emit ruleStatusCleared(id);
}

void AutomaticRules::refresh() {
  if (!kernel || stopped || revoking || rules.active() || refreshTask.running())
    return;
  refreshTask.start(
      this, [link = kernel] { return link->readAutomaticPolicy(); },
      [this, version = rulesVersion](std::optional<std::optional<policy::AppliedPolicy>> result) {
        if (stopped)
          return;
        if (result && *result && version == rulesVersion) {
          auto reconciliation = rules.reconcile(std::move(**result));
          for (const auto id : reconciliation.expired) {
            clearRuleStatus(id.value);
            origins.erase(id.value);
          }
          for (const auto &rule : reconciliation.resolved) {
            const auto id = rule.id.value;
            clearRuleStatus(id);
            reportedRules.insert(id);
            emit ruleStatusChanged(rule, origins.at(id), false);
            origins.erase(id);
          }
          emit changed();
        }
        startNext();
      });
}

void AutomaticRules::revoke(policy::AutomaticRule rule, std::function<void(bool)> finished) {
  if (stopped || revoking) {
    finished(false);
    return;
  }
  if (rules.cancel(rule.id)) {
    origins.erase(rule.id.value);
    finished(true);
    return;
  }
  revoking = true;
  ++rulesVersion;
  revocationTask.start(
      this,
      [link = kernel, running = worker.get(), rule] {
        if (running)
          running->wait();
        return !link || link->removeAutomaticRule(rule) == Result::Applied;
      },
      [this, rule, finished = std::move(finished)](std::optional<bool> removed) {
        if (stopped)
          return;
        if (rules.active())
          finishActive();
        revoking = false;
        if (removed.value_or(false)) {
          if (rules.withdrawn(rule))
            emit changed();
          origins.erase(rule.id.value);
          clearRuleStatus(rule.id.value);
        }
        finished(removed.value_or(false));
        startNext();
      });
}

void AutomaticRules::stop() {
  if (std::exchange(stopped, true))
    return;
  refreshTask.wait();
  revocationTask.wait();
  rules.discardPending();
  if (rules.active())
    finishActive();
}

void AutomaticRules::clearKernelRules() {
  if (submitted && kernel && !kernel->clearAutomaticRules())
    qWarning("Could not confirm removal of automatic rules.");
}
