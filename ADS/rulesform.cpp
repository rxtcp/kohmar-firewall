/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "rulesform.h"
#include "ui_rulesform.h"

#include <QCloseEvent>
#include <QLabel>
#include <QMessageBox>
#include <QScopedValueRollback>
#include <algorithm>

namespace {
constexpr int statusColumn = 10;

int rowForId(const QTableWidget &table, int id) {
  for (int row = 0; row < table.rowCount(); ++row)
    if (table.item(row, 0)->data(Qt::UserRole).toInt() == id)
      return row;
  return -1;
}

void writeRow(QTableWidget *table, int row, const Rule &rule) {
  const bool sorting = table->isSortingEnabled();
  table->setSortingEnabled(false);
  const QStringList protocols{"Any", "TCP", "UDP", "ICMP"};
  const auto port = [](int p) { return p == -1 ? QStringLiteral("Any") : QString::number(p); };
  const auto address = [](const QString &ip) {
    return ip == "-" ? QStringLiteral("Any") : ip.isEmpty() ? QObject::tr("Unresolved") : ip;
  };
  const QStringList columns{
      QString::number(qAbs(qint64(rule.id_rule))), rule.in_out == 1 ? "Input" : "Output",
      address(rule.ip_src), port(rule.port_src),
      address(rule.ip_dest), port(rule.port_dest),
      protocols.value(rule.proto), rule.action == _DROP ? "Deny" : "Accept",
      rule.host_name_src, rule.host_name_dest};
  for (int i = 0; i < columns.size(); ++i) {
    auto *item = new QTableWidgetItem(columns.at(i));
    item->setFlags(item->flags() & ~Qt::ItemIsEditable);
    if (i == 0) {
      item->setData(Qt::UserRole, rule.id_rule);
      item->setData(Qt::UserRole + 1, QVariant::fromValue(rule));
    }
    table->setItem(row, i, item);
  }
  table->setSortingEnabled(sorting);
}
}

RulesForm::RulesForm(QWidget *parent, QList<Rule *> *_user_rules, QList<Rule *> *_dyn_rules,
                     PolicyOperations &operations, UnixSemaphore *_sem_dyn_rules)
    : QWidget(parent), ui(new Ui::RulesForm), policy(operations) {
  ui->setupUi(this);
  for (auto *table : {ui->tableWidget, ui->tableWidget_2}) {
    table->setColumnCount(statusColumn + 1);
    table->setHorizontalHeaderItem(statusColumn, new QTableWidgetItem(tr("Status")));
    table->setColumnWidth(statusColumn, 160);
  }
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
  dynamic_rules = _dyn_rules;

  sem_dyn_rules = _sem_dyn_rules;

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
    writeRow(ui->tableWidget, 0, *r);
  }
}

void RulesForm::fillDynamicGrid() {
  sem_dyn_rules->wait();
  for (const Rule *r : *dynamic_rules) {
    ui->tableWidget_2->insertRow(0);
    writeRow(ui->tableWidget_2, 0, *r);
  }
  sem_dyn_rules->post();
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

QString RulesForm::ruleStatus(const Rule &rule, const QList<Rule> &kernelRules,
                              const std::optional<AdsFirewallState> &state) {
  if (!rule.id_rule)
    return tr("Awaiting DNS addresses");
  if (!state)
    return tr("Kernel status unavailable");
  const auto covers = [](const Rule &a, const Rule &b) {
    return a.in_out == b.in_out && (a.proto == 0 || a.proto == b.proto) &&
           (a.ip_src == "-" || a.ip_src == b.ip_src) && (a.ip_dest == "-" || a.ip_dest == b.ip_dest) &&
           (a.port_src == -1 || a.port_src == b.port_src) && (a.port_dest == -1 || a.port_dest == b.port_dest);
  };
  const auto current = std::find_if(kernelRules.cbegin(), kernelRules.cend(), [&](const Rule &candidate) {
    return candidate.id_rule == rule.id_rule && candidate.action == rule.action &&
           covers(candidate, rule) && covers(rule, candidate);
  });
  if (current == kernelRules.cend())
    return tr("Awaiting kernel synchronization");
  if (!state->configured)
    return tr("Filtering disabled");
  if (!state->hooks_active)
    return tr("Firewall hooks inactive");
  if (!state->enabled)
    return tr("Filtering paused");
  if (!state->policy_ready)
    return tr("Waiting for saved policy");
  const auto previous = std::find_if(kernelRules.cbegin(), current,
      [&](const Rule &earlier) { return covers(earlier, rule); });
  if (previous != current)
    return tr("Covered by rule %1").arg(previous->id_rule);
  return tr("%1 packets matched").arg(current->packetsMatched);
}

void RulesForm::setFirewallView(QList<Rule> rules, std::optional<AdsFirewallState> state) {
  kernelRules = std::move(rules);
  firewall = state;
  updateStatusCells();
}

void RulesForm::updateStatusCells() {
  for (auto *table : {ui->tableWidget, ui->tableWidget_2}) {
    const bool sorted = table->isSortingEnabled();
    table->setSortingEnabled(false);
    for (int row = 0; row < table->rowCount(); ++row) {
      const auto rule = table->item(row, 0)->data(Qt::UserRole + 1).value<Rule>();
      auto *cell = new QTableWidgetItem(ruleStatus(rule, kernelRules, firewall));
      cell->setFlags(cell->flags() & ~Qt::ItemIsEditable);
      table->setItem(row, statusColumn, cell);
    }
    table->setSortingEnabled(sorted);
  }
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
  QList<Rule> desired;
  for (auto *rule : additions)
    if (!isExist(rule))
      desired.append(*rule);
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
          auto *saved = new Rule(rule);
          user_rules->append(saved);
          const int row = ui->tableWidget->rowCount();
          ui->tableWidget->insertRow(row);
          writeRow(ui->tableWidget, row, *saved);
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
  setWriteActive(true);
  performing.commit();
  writeTask.start(
      this, [operations = policy, edited] { return operations.edit(edited); },
      [this, original](const std::optional<PolicyOperations::ChangeResult> &result) {
        setWriteActive(false);
        if (result && result->status == PolicyOperations::Status::Pending)
          emit policySyncPending();
        if (!result || !result->persisted) {
          status->setText(tr("Could not apply the edit."));
          return;
        }
        *original = result->rows.first();
        const int row = rowForId(*ui->tableWidget, original->id_rule);
        if (row >= 0)
          writeRow(ui->tableWidget, row, *original);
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
  QScopedValueRollback<bool> performing(operationActive, true);
  if (QMessageBox::question(this, tr("Rules"), tr("Remove the selected rule?"),
                            QMessageBox::Ok | QMessageBox::Cancel) != QMessageBox::Ok)
    return;
  setWriteActive(true);
  performing.commit();
  writeTask.start(
      this, [operations = policy, selected = *rule] { return operations.remove(selected); },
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

bool RulesForm::isExist(Rule *toCheck) {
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
  if (operationActive || policyRefreshActive)
    return;
  const int selected = ui->tableWidget_2->currentRow();
  if (selected < 0)
    return;
  const int id = ui->tableWidget_2->item(selected, 0)->data(Qt::UserRole).toInt();
  const auto found = std::find_if(dynamic_rules->cbegin(), dynamic_rules->cend(),
                                  [&](const Rule *r) { return r->id_rule == id; });
  if (found == dynamic_rules->cend())
    return;
  const Rule rule = **found;
  QScopedValueRollback<bool> performing(operationActive, true);
  if (QMessageBox::question(this, tr("Rules"), tr("Remove the selected automatic rule?"),
                            QMessageBox::Ok | QMessageBox::Cancel) != QMessageBox::Ok)
    return;
  setWriteActive(true);
  performing.commit();
  writeTask.start(
      this, [operations = policy, rule] { return operations.removeAutomatic(rule); },
      [this, id](std::optional<PolicyOperations::Status> removed) {
        setWriteActive(false);
        using Status = PolicyOperations::Status;
        if (removed != Status::Applied && removed != Status::SavedLocally) {
          status->setText(tr("Could not remove the rule."));
          return;
        }
        status->clear();
        for (int i = 0; i < dynamic_rules->size(); ++i)
          if (dynamic_rules->at(i)->id_rule == id) {
            delete dynamic_rules->takeAt(i);
            break;
          }
        reloadDynamicRules();
        emit dynamicRuleRemoved(id);
      });
}
