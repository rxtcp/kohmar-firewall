/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef RULESFORM_H
#define RULESFORM_H

#include "addruleform.h"
#include "rule_table.h"
#include "../../../Platform/qt/background_task.h"
#include "../../../Policy/application/policy_operations.h"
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
  using WriteCompletion = std::function<void(const std::optional<PolicyOperations::ChangeResult> &)>;
  using SubmitWrite = std::function<bool(policy::PolicyChange, QObject &, WriteCompletion)>;

  explicit RulesForm(QWidget *parent, QList<rule_table::Row> &userRules, PolicyOperations &operations,
                     AutomaticPolicy *automatic = nullptr, SubmitWrite submitWrite = {});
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
  void writePolicy(policy::PolicyChange change, WriteCompletion complete);
  void updateWriteControls();
  QLabel *status;
  bool operationActive = false;
  bool policyRefreshActive = false;
  bool applicationWrite = false;
  BackgroundTask writeTask;
  Ui::RulesForm *ui;
  QList<rule_table::Row> &userRules;
  PolicyOperations &policy;
  AutomaticPolicy *automatic;
  SubmitWrite submitWrite;
  policy::AppliedPolicy kernelRules;
  std::optional<policy::FilterState> firewall;
  void updateStatusCells();

  void fillUserGrid();
  void fillDynamicGrid();
};

#endif // RULESFORM_H
