#ifndef ADS_AUTOMATIC_POLICY_H
#define ADS_AUTOMATIC_POLICY_H

#include "../domain/automatic_rule_set.h"

#include <QMetaType>
#include <QObject>
#include <functional>

Q_DECLARE_METATYPE(policy::RuleId)

class AutomaticPolicy : public QObject {
  Q_OBJECT
public:
  enum class Origin { Tcp, Flow };
  enum class Error { InvalidRule, QueueOrIdLimit, NotConfirmed };
  Q_ENUM(Error)

  explicit AutomaticPolicy(QObject *parent = nullptr) : QObject(parent) {
    qRegisterMetaType<Error>();
    qRegisterMetaType<policy::RuleId>();
  }

  virtual policy::AppliedPolicy installedRules() const = 0;
  virtual void revoke(policy::AutomaticRule rule, std::function<void(bool)> finished) = 0;

signals:
  void error(AutomaticPolicy::Error reason, policy::RuleId id);
  void changed();
  void observed();
  void ruleStatusChanged(const policy::AutomaticRule &rule, AutomaticPolicy::Origin origin, bool pending);
  void ruleRejected(policy::RuleId id);
  void ruleStatusCleared(policy::RuleId id);
};

#endif
