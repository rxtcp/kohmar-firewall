/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "rulesform.h"
#include "rule_table.h"
#include "../Policy/application/automatic_rules.h"
#include "ui_rulesform.h"

#include <QCloseEvent>
#include <QLabel>
#include <QMessageBox>
#include <QPointer>
#include <QScopedValueRollback>
#include <algorithm>

RulesForm::RulesForm(QWidget *parent, QList<Rule *> *_user_rules, PolicyOperations &operations,
                     AutomaticRules *automatic)
    : QWidget(parent), ui(new Ui::RulesForm), policy(operations), automatic(automatic) {
  ui->setupUi(this);
  rule_table::configureStatus(*ui->tableWidget);
  rule_table::configureStatus(*ui->tableWidget_2);
  status = new QLabel(this);
  ui->tabWidget->setCornerWidget(status);

  ui->tableWidget->setColumnWidth(2, 140);
  ui->tableWidget->setColumnWidth(3, 120);
  ui->tableWidget->setColumnWidth(4, 140);
  ui->tableWidget->setColumnWidth(5, 120);
  ui->tableWidget->setColumnWidth(8, 145);
  ui->tableWidget->setColumnWidth(9, 145);
  ui->tableWidget_2->setColumnWidth(3, 120);
  ui->tableWidget_2->setColumnWidth(5, 120);
  ui->tableWidget_2->setColumnWidth(8, 145);
  ui->tableWidget_2->setColumnWidth(9, 145);

  user_rules = _user_rules;
  if (automatic)
    connect(automatic, &AutomaticRules::changed, this, &RulesForm::reloadDynamicRules);

  ui->tableWidget->setColumnHidden(0, true);
  // ui->tableWidget_2->setColumnHidden(0, true);

  fillUserGrid();
  fillDynamicGrid();
  updateStatusCells();
}

RulesForm::~RulesForm() {
  writeTask.wait();
  delete ui;
}

void RulesForm::fillUserGrid() {
  for (const Rule *r : *user_rules) {
    ui->tableWidget->insertRow(0);
    rule_table::writeRow(ui->tableWidget, 0, *r);
  }
}

void RulesForm::fillDynamicGrid() {
  if (!automatic)
    return;
  for (const auto &rule : automatic->installedRules()) {
    ui->tableWidget_2->insertRow(0);
    rule_table::writeRow(ui->tableWidget_2, 0, presentAppliedRule(rule));
  }
}

void RulesForm::reloadDynamicRules() {
  ui->tableWidget_2->setRowCount(0);
  fillDynamicGrid();
  updateStatusCells();
}

void RulesForm::reloadUserRules() {
  ui->tableWidget->setRowCount(0);
  fillUserGrid();
  updateStatusCells();
}

void RulesForm::setFirewallView(QList<Rule> rules, std::optional<policy::FilterState> state) {
  kernelRules = std::move(rules);
  firewall = state;
  updateStatusCells();
}

void RulesForm::updateStatusCells() {
  rule_table::updateStatuses(*ui->tableWidget, kernelRules, firewall);
  rule_table::updateStatuses(*ui->tableWidget_2, kernelRules, firewall);
}

void RulesForm::closeEvent(QCloseEvent *event) {
  if (operationActive) {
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
  updateWriteControls();
}

void RulesForm::updateWriteControls() {
  const bool enabled = !operationActive && !policyRefreshActive;
  for (auto *button : {ui->pushButton, ui->pushButton_2, ui->pushButton_3, ui->pushButton_6})
    button->setEnabled(enabled);
}

void RulesForm::on_pushButton_clicked() {
  if (operationActive || policyRefreshActive)
    return;
  QScopedValueRollback<bool> performing(operationActive, true);
  QList<Rule *> additions;
  AddRuleForm editor(this, &additions, nullptr);
  editor.setFixedSize(editor.size());
  editor.exec();
  status->clear();
  if (!editor.okay_flag) {
    qDeleteAll(additions);
    return;
  }
  QList<policy::CreateRule> desired;
  for (const auto *rule : additions) {
    if (isExist(rule))
      continue;
    const auto criteria = ruleCriteria(*rule);
    if (!criteria) {
      qDeleteAll(additions);
      status->setText(tr("Could not apply the new rules."));
      return;
    }
    desired.append(*criteria);
  }
  qDeleteAll(additions);
  if (desired.isEmpty()) {
    QMessageBox::information(this, tr("Rules"), tr("The rule already exists!"));
    return;
  }
  setWriteActive(true);
  performing.commit();
  writeTask.start(
      this,
      [operations = policy, rows = std::move(desired)]() mutable { return operations.add(std::move(rows)); },
      [this](const std::optional<PolicyOperations::ChangeResult> &result) {
        setWriteActive(false);
        if (result && result->status == PolicyOperations::Status::Pending)
          emit policySyncPending();
        if (!result || !result->persisted) {
          status->setText(tr("Could not apply the new rules."));
          return;
        }
        for (const auto &rule : result->rows) {
          auto *saved = new Rule(presentRule(rule));
          user_rules->append(saved);
          const int row = ui->tableWidget->rowCount();
          ui->tableWidget->insertRow(row);
          rule_table::writeRow(ui->tableWidget, row, *saved);
        }
        updateStatusCells();
        status->setText(result->status == PolicyOperations::Status::Pending
                            ? tr("Saved. Waiting for the kernel.")
                            : QString());
      });
}

void RulesForm::on_pushButton_2_clicked() {
  if (operationActive || policyRefreshActive)
    return;
  const int selected = ui->tableWidget->currentRow();
  if (selected < 0)
    return;
  const int id = ui->tableWidget->item(selected, 0)->data(Qt::UserRole).toInt();
  if (!id) {
    status->setText(tr("This DNS selector is awaiting addresses."));
    return;
  }
  const auto found = std::find_if(user_rules->cbegin(), user_rules->cend(),
                                  [&](const Rule *r) { return r->id_rule == id; });
  if (found == user_rules->cend())
    return;
  auto *original = *found;
  auto edited = *original;
  QScopedValueRollback<bool> performing(operationActive, true);
  AddRuleForm editor(this, nullptr, &edited);
  editor.setFixedSize(editor.size());
  editor.exec();
  if (!editor.okay_flag)
    return;
  if (isExist(&edited)) {
    QMessageBox::information(this, tr("Rules"), tr("The rule already exists!"));
    return;
  }
  const auto criteria = ruleCriteria(edited);
  if (!criteria) {
    status->setText(tr("Could not apply the edit."));
    return;
  }
  setWriteActive(true);
  performing.commit();
  writeTask.start(
      this, [operations = policy, edit = policy::EditRule{{id}, *criteria}] { return operations.edit(edit); },
      [this, original](const std::optional<PolicyOperations::ChangeResult> &result) {
        setWriteActive(false);
        if (result && result->status == PolicyOperations::Status::Pending)
          emit policySyncPending();
        if (!result || !result->persisted) {
          status->setText(tr("Could not apply the edit."));
          return;
        }
        *original = presentRule(result->rows.first());
        const int row = rule_table::rowForId(*ui->tableWidget, original->id_rule);
        if (row >= 0)
          rule_table::writeRow(ui->tableWidget, row, *original);
        updateStatusCells();
        status->setText(result->status == PolicyOperations::Status::Pending
                            ? tr("Saved. Waiting for the kernel.")
                            : QString());
      });
}

void RulesForm::on_pushButton_3_clicked() {
  if (operationActive || policyRefreshActive)
    return;
  const int selected = ui->tableWidget->currentRow();
  if (selected < 0)
    return;
  const auto *cell = ui->tableWidget->item(selected, 0);
  const int id = cell->data(Qt::UserRole).toInt();
  const auto shown = cell->data(Qt::UserRole + 1).value<Rule>();
  const auto found = std::find_if(user_rules->cbegin(), user_rules->cend(), [&](const Rule *rule) {
    return rule->id_rule == id && (id || (rule->priority == shown.priority &&
           rule->host_name_src == shown.host_name_src && rule->host_name_dest == shown.host_name_dest));
  });
  if (found == user_rules->cend())
    return;
  auto *rule = *found;
  policy::RemoveRule selectedRule = policy::RuleId{id};
  if (!id) {
    const auto selector = inactiveSelector(*rule);
    if (!selector) {
      status->setText(tr("Could not remove the rule."));
      return;
    }
    selectedRule = *selector;
  }
  QScopedValueRollback<bool> performing(operationActive, true);
  if (QMessageBox::question(this, tr("Rules"), tr("Remove the selected rule?"),
                            QMessageBox::Ok | QMessageBox::Cancel) != QMessageBox::Ok)
    return;
  setWriteActive(true);
  performing.commit();
  writeTask.start(
      this, [operations = policy, selectedRule] { return operations.remove(selectedRule); },
      [this, rule](const std::optional<PolicyOperations::ChangeResult> &result) {
        setWriteActive(false);
        if (result && result->status == PolicyOperations::Status::Pending)
          emit policySyncPending();
        if (!result || !result->persisted) {
          status->setText(tr("Could not remove the rule."));
          return;
        }
        user_rules->removeOne(rule);
        delete rule;
        reloadUserRules();
        status->setText(result->status == PolicyOperations::Status::Pending
                            ? tr("Saved. Waiting for the kernel.")
                            : QString());
      });
}

bool RulesForm::isExist(const Rule *toCheck) {
  for (const Rule *r : *user_rules)
    if (r->id_rule != toCheck->id_rule && r->action == toCheck->action &&
        r->in_out == toCheck->in_out && r->proto == toCheck->proto &&
        r->ip_src == toCheck->ip_src && r->ip_dest == toCheck->ip_dest &&
        r->host_name_src.compare(toCheck->host_name_src, Qt::CaseInsensitive) == 0 &&
        r->host_name_dest.compare(toCheck->host_name_dest, Qt::CaseInsensitive) == 0 &&
        r->port_src == toCheck->port_src && r->port_dest == toCheck->port_dest)
      return true;
  return false;
}

void RulesForm::on_pushButton_6_clicked() {
  if (operationActive || policyRefreshActive || !automatic)
    return;
  const int selected = ui->tableWidget_2->currentRow();
  if (selected < 0)
    return;
  const int id = ui->tableWidget_2->item(selected, 0)->data(Qt::UserRole).toInt();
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
