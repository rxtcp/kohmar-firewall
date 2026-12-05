/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef ADDRULEFORM_H
#define ADDRULEFORM_H

#include "../Common/policy_rule.h"
#include <QDialog>

namespace Ui {
class AddRuleForm;
}

class AddRuleForm : public QDialog {
  Q_OBJECT

public:
  explicit AddRuleForm(QWidget *parent = 0, QList<Rule *> *_list = NULL,
                       Rule *_rule = NULL);
  ~AddRuleForm() override;

  bool okay_flag = false;

private slots:
  void on_pushButtonOk_clicked();
  void on_pushButtonCancel_clicked();
  void on_checkBoxSrcAdrAny_clicked();
  void on_checkBoxDstAAny_clicked();
  void on_checkBoxSrcPortAny_clicked();
  void on_checkBoxDstPortAny_clicked();

private:
  Ui::AddRuleForm *ui;
  Rule *rule;
  QList<Rule *> *rList;
  void setLookupPending(bool pending);
  void acceptRule(const Rule &candidate, const QStringList &sources, const QStringList &destinations);
};

#endif // ADDRULEFORM_H
