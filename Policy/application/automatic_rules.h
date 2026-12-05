#ifndef ADS_AUTOMATIC_RULES_H
#define ADS_AUTOMATIC_RULES_H

#include "../../Common/utils/background_task.h"
#include "policy_ports.h"

#include <QObject>
#include <QSet>
#include <QThread>
#include <functional>
#include <map>
#include <memory>

class AutomaticRules : public QObject {
  Q_OBJECT
public:
  enum class Origin { Tcp, Flow };

  explicit AutomaticRules(std::shared_ptr<const PolicyKernel> kernel, QObject *parent = nullptr);
  ~AutomaticRules() override;

  bool loadInitial();
  policy::AppliedPolicy installedRules() const;
  std::optional<policy::AutomaticRule> enqueue(const policy::RuleMatch &match, Origin origin);
  void revoke(policy::AutomaticRule rule, std::function<void(bool)> finished);
  void refresh();
  void clearKernelRules();
  void stop();

signals:
  void error(const QString &message);
  void changed();
  void ruleStatusChanged(const policy::AutomaticRule &rule, AutomaticRules::Origin origin, bool pending);
  void ruleStatusCleared(int id);

private:
  policy::AutomaticRuleSet rules;
  std::shared_ptr<const PolicyKernel> kernel;
  std::map<int, Origin> origins;
  QSet<int> reportedRules;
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
  void clearRuleStatus(int id);
};

#endif
