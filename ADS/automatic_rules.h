#ifndef ADS_AUTOMATIC_RULES_H
#define ADS_AUTOMATIC_RULES_H

#include "../Common/netlinkmanager.h"

#include <QObject>
#include <QPointer>
#include <QTableWidget>
#include <QThread>
#include <deque>
#include <memory>

class AutomaticRules : public QObject {
  Q_OBJECT
public:
  static constexpr int alertHistoryLimit = 512;

  AutomaticRules(QList<Rule *> &rules, NetLinkManager *kernel, int &nextId, QObject *parent = nullptr);
  ~AutomaticRules() override;

  void enqueue(Rule rule, QTableWidgetItem &alert, QTableWidget &table);
  bool revoke(const QTableWidgetItem &alert, QTableWidget &table);
  void stop();

signals:
  void error(const QString &message);
  void changed();

private:
  struct Request {
    Rule rule;
    QPointer<QTableWidget> table;
    bool confirmed = false;
  };

  QList<Rule *> &rules;
  NetLinkManager *kernel;
  int &nextId;
  std::deque<Request> pending;
  std::unique_ptr<Request> active;
  std::unique_ptr<QThread> worker;

  void startNext();
  void finishActive();
};

#endif
