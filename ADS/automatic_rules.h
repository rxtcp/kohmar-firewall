#ifndef ADS_AUTOMATIC_RULES_H
#define ADS_AUTOMATIC_RULES_H

#include "../Common/netlinkmanager.h"
#include "background_task.h"

#include <QObject>
#include <QHash>
#include <QPointer>
#include <QTableWidget>
#include <QThread>
#include <deque>
#include <functional>
#include <memory>

class AutomaticRules : public QObject {
  Q_OBJECT
public:
  static constexpr int alertHistoryLimit = 512;

  AutomaticRules(QList<Rule *> &rules, NetLinkManager *kernel, int &nextId, QObject *parent = nullptr);
  ~AutomaticRules() override;

  void enqueue(Rule rule, QTableWidgetItem &alert, QTableWidget &table);
  bool revoke(const QTableWidgetItem &alert, QTableWidget &table);
  void revokeAsync(const QTableWidgetItem &alert, std::function<void(bool)> finished);
  void refresh();
  void forgetRemovedRule(int id);
  void clearKernelRules();
  void stop();

signals:
  void error(const QString &message);
  void changed();
  void revoked(int id);

private:
  struct Request {
    Rule rule;
    QPointer<QTableWidget> table;
    NetLinkManager::PolicyResult result = NetLinkManager::PolicyResult::Rejected;
  };

  QList<Rule *> &rules;
  NetLinkManager *kernel;
  int &nextId;
  std::deque<Request> pending;
  QList<Request> unconfirmed;
  QHash<int, QPointer<QTableWidget>> displayedRules;
  std::unique_ptr<Request> active;
  std::unique_ptr<QThread> worker;
  BackgroundTask refreshTask;
  BackgroundTask revocationTask;
  quint64 rulesVersion = 0;
  bool revoking = false;
  bool submitted = false;

  void startNext();
  void finishActive();
  void removeDisplay(int id);
};

#endif
