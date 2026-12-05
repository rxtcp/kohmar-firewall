/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef RULESFORM_H
#define RULESFORM_H

#include "addruleform.h"
#include "../Common/utils/background_task.h"
#include "../Policy/application/policy_operations.h"
#include <QDebug>
#include <QWidget>
#include <optional>

class QLabel;
class QCloseEvent;
class AutomaticRules;
namespace Ui {
class RulesForm;
}

class RulesForm : public QWidget {
  Q_OBJECT

public:
  explicit RulesForm(QWidget *parent, QList<Rule *> *_user_rules, PolicyOperations &operations,
                     AutomaticRules *automatic = nullptr);
  ~RulesForm();

  void reloadDynamicRules();
  void reloadUserRules();
  void setFirewallView(QList<Rule> rules, std::optional<policy::FilterState> state);
  bool isOperationActive() const { return operationActive; }
  void setPolicyRefreshActive(bool active);

signals:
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
  PolicyOperations &policy;
  AutomaticRules *automatic;
  QList<Rule> kernelRules;
  std::optional<policy::FilterState> firewall;
  void updateStatusCells();

  void fillUserGrid();
  void fillDynamicGrid();
  bool isExist(const Rule *r);
};

#endif // RULESFORM_H
