/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "rulesform.h"
#include "../../messages/policy_message.h"
#include "rule_table.h"
#include "../../../Policy/application/automatic_policy.h"
#include "ui_rulesform.h"

#include <QCloseEvent>
#include <QLabel>
#include <QMessageBox>
#include <QPointer>
#include <QScopedValueRollback>
#include <algorithm>

RulesForm::RulesForm(QWidget *parent, QList<rule_table::Row> &userRules, PolicyOperations &operations,
                     AutomaticPolicy *automatic, SubmitWrite submitWrite)
    : QWidget(parent), ui(new Ui::RulesForm), userRules(userRules), policy(operations), automatic(automatic),
      submitWrite(std::move(submitWrite)) {
  ui->setupUi(this);
  rule_table::configureStatus(*ui->savedRulesTable);
  rule_table::configureStatus(*ui->automaticRulesTable);
  status = new QLabel(this);
  ui->ruleTabs->setCornerWidget(status);

  ui->savedRulesTable->setColumnWidth(2, 140);
  ui->savedRulesTable->setColumnWidth(3, 120);
  ui->savedRulesTable->setColumnWidth(4, 140);
  ui->savedRulesTable->setColumnWidth(5, 120);
  ui->savedRulesTable->setColumnWidth(8, 145);
  ui->savedRulesTable->setColumnWidth(9, 145);
  ui->automaticRulesTable->setColumnWidth(3, 120);
  ui->automaticRulesTable->setColumnWidth(5, 120);
  ui->automaticRulesTable->setColumnWidth(8, 145);
  ui->automaticRulesTable->setColumnWidth(9, 145);

  if (automatic)
    connect(automatic, &AutomaticPolicy::changed, this, &RulesForm::reloadDynamicRules);

  ui->savedRulesTable->setColumnHidden(0, true);
  // ui->automaticRulesTable->setColumnHidden(0, true);

  fillUserGrid();
  fillDynamicGrid();
  updateStatusCells();
}

RulesForm::~RulesForm() {
  writeTask.wait();
  delete ui;
}

void RulesForm::fillUserGrid() {
  for (const auto &rule : userRules) {
    ui->savedRulesTable->insertRow(0);
    rule_table::writeRow(ui->savedRulesTable, 0, rule);
  }
}

void RulesForm::fillDynamicGrid() {
  if (!automatic)
    return;
  for (const auto &rule : automatic->installedRules()) {
    ui->automaticRulesTable->insertRow(0);
    rule_table::writeRow(ui->automaticRulesTable, 0, rule_table::project(rule));
  }
}

void RulesForm::reloadDynamicRules() {
  ui->automaticRulesTable->setRowCount(0);
  fillDynamicGrid();
  updateStatusCells();
}

void RulesForm::reloadUserRules() {
  ui->savedRulesTable->setRowCount(0);
  fillUserGrid();
  updateStatusCells();
}

void RulesForm::setFirewallView(policy::AppliedPolicy rules, std::optional<policy::FilterState> state) {
  kernelRules = std::move(rules);
  firewall = state;
  updateStatusCells();
}

void RulesForm::updateStatusCells() {
  rule_table::updateStatuses(*ui->savedRulesTable, kernelRules, firewall);
  rule_table::updateStatuses(*ui->automaticRulesTable, kernelRules, firewall);
}

void RulesForm::closeEvent(QCloseEvent *event) {
  if (operationActive && !applicationWrite) {
    event->ignore();
    return;
  }
  QWidget::closeEvent(event);
}

void RulesForm::setPolicyRefreshActive(bool active) {
  policyRefreshActive = active;
  updateWriteControls();
}

void RulesForm::setWriteActive(bool active) {
  operationActive = active;
  if (!active)
    applicationWrite = false;
  updateWriteControls();
}

void RulesForm::writePolicy(policy::PolicyChange change, WriteCompletion complete) {
  if (submitWrite) {
    applicationWrite = true;
    if (!submitWrite(std::move(change), *this, std::move(complete))) {
      setWriteActive(false);
      status->setText(tr("A policy operation is already in progress."));
    }
    return;
  }
  writeTask.start(
      this,
      [operations = policy, change = std::move(change)]() mutable {
        return operations.execute(std::move(change));
      },
      std::move(complete));
}

void RulesForm::updateWriteControls() {
  const bool enabled = !operationActive && !policyRefreshActive;
  for (auto *button : {ui->addRuleButton, ui->editRuleButton, ui->removeRuleButton, ui->revokeRuleButton})
    button->setEnabled(enabled);
}

void RulesForm::on_addRuleButton_clicked() {
  if (operationActive || policyRefreshActive)
    return;
  QScopedValueRollback<bool> performing(operationActive, true);
  AddRuleForm editor(this, policy);
  editor.setFixedSize(editor.size());
  const auto outcome = editor.exec();
  status->clear();
  if (outcome != QDialog::Accepted)
    return;
  setWriteActive(true);
  performing.commit();
  writePolicy(editor.takeAdditions(), [this](const std::optional<PolicyOperations::ChangeResult> &result) {
    setWriteActive(false);
    if (result && result->error == policy::RuleChangeError::Duplicate) {
      QMessageBox::information(this, tr("Rules"), tr("The rule already exists!"));
      return;
    }
    if (!result || !result->persisted) {
      status->setText(result && result->issue ? policyPublicationMessage(*result->issue)
                                              : tr("Could not apply the new rules."));
      return;
    }
    for (const auto &rule : result->rows) {
      if (rule_table::rowForId(*ui->savedRulesTable, rule.rule.id.value) >= 0)
        continue;
      const auto saved = rule_table::project(rule);
      userRules.append(saved);
      const int row = ui->savedRulesTable->rowCount();
      ui->savedRulesTable->insertRow(row);
      rule_table::writeRow(ui->savedRulesTable, row, saved);
    }
    updateStatusCells();
    status->setText(result->status == PolicyOperations::Status::Pending ? tr("Saved. Waiting for the kernel.")
                                                                        : QString());
  });
}

void RulesForm::on_editRuleButton_clicked() {
  if (operationActive || policyRefreshActive)
    return;
  const int selected = ui->savedRulesTable->currentRow();
  if (selected < 0)
    return;
  const int id = ui->savedRulesTable->item(selected, 0)->data(Qt::UserRole).toInt();
  if (!id) {
    status->setText(tr("This DNS selector is awaiting addresses."));
    return;
  }
  const auto found = std::find_if(userRules.cbegin(), userRules.cend(),
                                  [id](const auto &row) { return row.id.value == id; });
  if (found == userRules.cend())
    return;
  QScopedValueRollback<bool> performing(operationActive, true);
  AddRuleForm editor(this, policy, policy::EditRule{{id}, found->criteria});
  editor.setFixedSize(editor.size());
  if (editor.exec() != QDialog::Accepted)
    return;
  setWriteActive(true);
  performing.commit();
  writePolicy(
      *editor.editedRule(), [this, id](const std::optional<PolicyOperations::ChangeResult> &result) {
        setWriteActive(false);
        if (result && result->error == policy::RuleChangeError::Duplicate) {
          QMessageBox::information(this, tr("Rules"), tr("The rule already exists!"));
          return;
        }
        if (!result || !result->persisted) {
          status->setText(result && result->issue ? policyPublicationMessage(*result->issue)
                                                  : tr("Could not apply the edit."));
          return;
        }
        const auto current = std::find_if(userRules.begin(), userRules.end(),
                                          [id](const auto &rule) { return rule.id.value == id; });
        if (current != userRules.end()) {
          *current = rule_table::project(result->rows.first());
          const int row = rule_table::rowForId(*ui->savedRulesTable, id);
          if (row >= 0)
            rule_table::writeRow(ui->savedRulesTable, row, *current);
        }
        updateStatusCells();
        status->setText(result->status == PolicyOperations::Status::Pending
                            ? tr("Saved. Waiting for the kernel.")
                            : QString());
      });
}

void RulesForm::on_removeRuleButton_clicked() {
  if (operationActive || policyRefreshActive)
    return;
  const int selected = ui->savedRulesTable->currentRow();
  if (selected < 0)
    return;
  const auto *cell = ui->savedRulesTable->item(selected, 0);
  const int id = cell->data(Qt::UserRole).toInt();
  const auto shown = cell->data(Qt::UserRole + 1).value<rule_table::Row>();
  const auto matches = [id, shown](const auto &row) {
    if (row.id.value != id)
      return false;
    if (id)
      return true;
    return row.inactive && shown.inactive &&
           row.inactive->selector.priority.value == shown.inactive->selector.priority.value &&
           policy::sameRuleCriteria(row.criteria, shown.criteria);
  };
  if (std::none_of(userRules.cbegin(), userRules.cend(), matches))
    return;
  const policy::RemoveRule selectedRule =
      shown.inactive ? policy::RemoveRule{*shown.inactive} : policy::RemoveRule{policy::RuleId{id}};
  QScopedValueRollback<bool> performing(operationActive, true);
  if (QMessageBox::question(this, tr("Rules"), tr("Remove the selected rule?"),
                            QMessageBox::Ok | QMessageBox::Cancel) != QMessageBox::Ok)
    return;
  setWriteActive(true);
  performing.commit();
  writePolicy(selectedRule, [this, matches](const std::optional<PolicyOperations::ChangeResult> &result) {
    setWriteActive(false);
    if (!result || !result->persisted) {
      status->setText(result && result->issue ? policyPublicationMessage(*result->issue)
                                              : tr("Could not remove the rule."));
      return;
    }
    const auto current = std::find_if(userRules.begin(), userRules.end(), matches);
    if (current != userRules.end())
      userRules.erase(current);
    reloadUserRules();
    status->setText(result->status == PolicyOperations::Status::Pending ? tr("Saved. Waiting for the kernel.")
                                                                        : QString());
  });
}

void RulesForm::on_revokeRuleButton_clicked() {
  if (operationActive || policyRefreshActive || !automatic)
    return;
  const int selected = ui->automaticRulesTable->currentRow();
  if (selected < 0)
    return;
  const int id = ui->automaticRulesTable->item(selected, 0)->data(Qt::UserRole).toInt();
  const auto installed = automatic->installedRules();
  const auto found = std::find_if(installed.cbegin(), installed.cend(),
                                  [&](const policy::AppliedRule &rule) { return rule.id.value == id; });
  if (found == installed.cend())
    return;
  const policy::AutomaticRule rule{found->id, found->match};
  QScopedValueRollback<bool> performing(operationActive, true);
  if (QMessageBox::question(this, tr("Rules"), tr("Remove the selected automatic rule?"),
                            QMessageBox::Ok | QMessageBox::Cancel) != QMessageBox::Ok)
    return;
  setWriteActive(true);
  performing.commit();
  automatic->revoke(rule, [self = QPointer<RulesForm>(this)](bool removed) {
    if (!self)
      return;
    self->setWriteActive(false);
    if (removed)
      self->status->clear();
    else
      self->status->setText(tr("Could not remove the rule."));
  });
}
