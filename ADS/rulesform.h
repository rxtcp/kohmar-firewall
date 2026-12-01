/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef RULESFORM_H
#define RULESFORM_H

#include "../Common/dbmanager.h"
#include "../Common/netlinkmanager.h"
#include "../Common/structs.h"
#include "../Common/utils/UnixSemaphore.h"
#include "addruleform.h"
#include "background_task.h"
#include <QDebug>
#include <QWidget>
#include <QtSql>
#include <optional>

class QLabel;
class QCloseEvent;
namespace Ui {
class RulesForm;
}

class RulesForm : public QWidget {
  Q_OBJECT

public:
  explicit RulesForm(QWidget *parent = 0, QList<Rule *> *_user_rules = 0,
                     QList<Rule *> *_dyn_rules = 0, NetLinkManager *mng = 0,
                     UnixSemaphore *_sem_dyn_rules = 0);
  ~RulesForm();

  void reloadDynamicRules();
  void reloadUserRules();
  void setFirewallView(QList<Rule> rules, std::optional<AdsFirewallState> state);
  static QString ruleStatus(const Rule &rule, const QList<Rule> &kernelRules,
                            const std::optional<AdsFirewallState> &state);
  bool isOperationActive() const { return operationActive; }
  void setPolicyRefreshActive(bool active);

signals:
  void dynamicRuleRemoved(int id);
  void policySyncPending();

private slots:
  void on_pushButton_clicked();
  void on_pushButton_2_clicked();
  void on_pushButton_3_clicked();
  void on_pushButton_6_clicked();

private:
  void closeEvent(QCloseEvent *event) override;
  void setWriteActive(bool active);
  void updateWriteControls();
  QLabel *status;
  bool operationActive = false;
  bool policyRefreshActive = false;
  BackgroundTask writeTask;
  Ui::RulesForm *ui;
  QList<Rule *> *user_rules;
  QList<Rule *> *dynamic_rules;
  NetLinkManager *nlManager;
  UnixSemaphore *sem_dyn_rules;
  QList<Rule> kernelRules;
  std::optional<AdsFirewallState> firewall;
  void updateStatusCells();

  void fillUserGrid();
  void fillDynamicGrid();
  bool isExist(Rule *r);
};

#endif // RULESFORM_H
