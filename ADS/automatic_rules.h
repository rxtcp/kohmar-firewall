#ifndef ADS_AUTOMATIC_RULES_H
#define ADS_AUTOMATIC_RULES_H

#include "../Common/netlinkmanager.h"
#include "alert_history.h"
#include "background_task.h"

#include <QObject>
#include <QSet>
#include <QThread>
#include <deque>
#include <functional>
#include <memory>

class AutomaticRules : public QObject {
  Q_OBJECT
public:
  enum class Origin { Tcp, Flow };

  AutomaticRules(QList<Rule *> &rules, NetLinkManager *kernel, int &nextId, QObject *parent = nullptr);
  ~AutomaticRules() override;

  void enqueue(Rule rule, AlertId alert, Origin origin);
  void forgetAlert(AlertId alert);
  bool revoke(AlertId alert);
  void revokeAsync(AlertId alert, std::function<void(bool)> finished);
  void refresh();
  void forgetRemovedRule(int id);
  void clearKernelRules();
  void stop();

signals:
  void error(const QString &message);
  void changed();
  void revoked(int id);
  void ruleStatusChanged(const Rule &rule, AutomaticRules::Origin origin, bool pending);
  void ruleStatusCleared(int id);

private:
  struct Request {
    Rule rule;
    Origin origin;
    NetLinkManager::PolicyResult result = NetLinkManager::PolicyResult::Rejected;
  };

  QList<Rule *> &rules;
  NetLinkManager *kernel;
  int &nextId;
  std::deque<Request> pending;
  QList<Request> unconfirmed;
  std::map<AlertId, Rule> linkedRules;
  QSet<int> reportedRules;
  std::unique_ptr<Request> active;
  std::unique_ptr<QThread> worker;
  BackgroundTask refreshTask;
  BackgroundTask revocationTask;
  quint64 rulesVersion = 0;
  bool revoking = false;
  bool submitted = false;

  void startNext();
  void finishActive();
  void clearRuleStatus(int id);
};

#endif
