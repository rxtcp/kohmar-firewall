#ifndef ADS_AUTOMATIC_POLICY_H
#define ADS_AUTOMATIC_POLICY_H

#include "../domain/automatic_rule_set.h"

#include <QObject>
#include <functional>

class AutomaticPolicy : public QObject {
  Q_OBJECT
public:
  using QObject::QObject;
  enum class Origin { Tcp, Flow };

  virtual policy::AppliedPolicy installedRules() const = 0;
  virtual void revoke(policy::AutomaticRule rule, std::function<void(bool)> finished) = 0;

signals:
  void error(const QString &message);
  void changed();
  void ruleStatusChanged(const policy::AutomaticRule &rule, AutomaticPolicy::Origin origin, bool pending);
  void ruleStatusCleared(int id);
};

#endif
