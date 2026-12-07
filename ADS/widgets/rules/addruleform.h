/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef ADDRULEFORM_H
#define ADDRULEFORM_H

#include "../../../Policy/application/policy_operations.h"
#include <QDialog>

namespace Ui {
class AddRuleForm;
}

class AddRuleForm : public QDialog {
  Q_OBJECT

public:
  AddRuleForm(QWidget *parent, const PolicyOperations &policy,
              std::optional<policy::EditRule> editing = std::nullopt);
  ~AddRuleForm() override;

  QList<policy::CreateRule> takeAdditions() { return std::move(additions); }
  const std::optional<policy::EditRule> &editedRule() const { return editing; }

private slots:
  void on_pushButtonOk_clicked();
  void on_pushButtonCancel_clicked();
  void on_checkBoxSrcAdrAny_clicked();
  void on_checkBoxDstAAny_clicked();
  void on_checkBoxSrcPortAny_clicked();
  void on_checkBoxDstPortAny_clicked();

private:
  Ui::AddRuleForm *ui;
  const PolicyOperations policy;
  std::optional<policy::EditRule> editing;
  QList<policy::CreateRule> additions;
  void setLookupPending(bool pending);
  void finishCreation(const PolicyOperations::PreparedRules &result);
};

#endif // ADDRULEFORM_H
