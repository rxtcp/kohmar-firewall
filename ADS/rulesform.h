/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef RULESFORM_H
#define RULESFORM_H

#include "addruleform.h"
#include "rule_table.h"
#include "../Common/utils/background_task.h"
#include "../Policy/application/policy_operations.h"
#include <QDebug>
#include <QWidget>
#include <optional>

class QLabel;
class QCloseEvent;
class AutomaticPolicy;
namespace Ui {
class RulesForm;
}

class RulesForm : public QWidget {
  Q_OBJECT

public:
  explicit RulesForm(QWidget *parent, QList<rule_table::Row> &userRules, PolicyOperations &operations,
                     AutomaticPolicy *automatic = nullptr);
  ~RulesForm();

  void reloadDynamicRules();
  void reloadUserRules();
  void setFirewallView(policy::AppliedPolicy rules, std::optional<policy::FilterState> state);
  bool isOperationActive() const { return operationActive; }
  void setPolicyRefreshActive(bool active);

private slots:
  void on_addRuleButton_clicked();
  void on_editRuleButton_clicked();
  void on_removeRuleButton_clicked();
  void on_revokeRuleButton_clicked();

private:
  void closeEvent(QCloseEvent *event) override;
  void setWriteActive(bool active);
  void updateWriteControls();
  QLabel *status;
  bool operationActive = false;
  bool policyRefreshActive = false;
  BackgroundTask writeTask;
  Ui::RulesForm *ui;
  QList<rule_table::Row> &userRules;
  PolicyOperations &policy;
  AutomaticPolicy *automatic;
  policy::AppliedPolicy kernelRules;
  std::optional<policy::FilterState> firewall;
  void updateStatusCells();

  void fillUserGrid();
  void fillDynamicGrid();
};

#endif // RULESFORM_H
