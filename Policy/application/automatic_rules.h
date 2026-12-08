#ifndef ADS_AUTOMATIC_RULES_H
#define ADS_AUTOMATIC_RULES_H

#include "../../Platform/qt/background_task.h"
#include "automatic_policy.h"
#include "policy_ports.h"

#include <QObject>
#include <QThread>
#include <functional>
#include <map>
#include <memory>
#include <set>

class AutomaticRules final : public AutomaticPolicy {
public:
  explicit AutomaticRules(std::shared_ptr<const PolicyKernel> kernel, QObject *parent = nullptr);
  ~AutomaticRules() override;

  bool loadInitial();
  policy::AppliedPolicy installedRules() const override;
  std::optional<policy::AutomaticRule> enqueue(const policy::RuleMatch &match, Origin origin);
  void revoke(policy::AutomaticRule rule, std::function<void(bool)> finished) override;
  void refresh();
  void clearKernelRules();
  void stop();

private:
  policy::AutomaticRuleSet rules;
  std::shared_ptr<const PolicyKernel> kernel;
  std::map<policy::RuleId, Origin> origins;
  std::set<policy::RuleId> reportedRules;
  std::unique_ptr<QThread> worker;
  policy::PublicationResult activeResult = policy::PublicationResult::Rejected;
  BackgroundTask refreshTask;
  BackgroundTask revocationTask;
  quint64 rulesVersion = 0;
  bool revoking = false;
  bool submitted = false;
  bool stopped = false;

  void startNext();
  void finishActive();
  void clearRuleStatus(policy::RuleId id);
};

#endif
