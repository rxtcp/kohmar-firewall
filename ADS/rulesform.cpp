/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "rulesform.h"
#include "ui_rulesform.h"

#include <QLabel>

namespace {
void writeRow(QTableWidget *table, int row, const Rule &rule) {
  const bool sorting = table->isSortingEnabled();
  table->setSortingEnabled(false);
  const QStringList protocols{"Any", "TCP", "UDP", "ICMP"};
  const auto port = [](int p) { return p == -1 ? QStringLiteral("Any") : QString::number(p); };
  const QStringList columns{
      QString::number(qAbs(qint64(rule.id_rule))), rule.in_out == 1 ? "Input" : "Output",
      rule.ip_src == "-" ? "Any" : rule.ip_src, port(rule.port_src),
      rule.ip_dest == "-" ? "Any" : rule.ip_dest, port(rule.port_dest),
      protocols.value(rule.proto), rule.action == _DROP ? "Deny" : "Accept",
      rule.host_name_src, rule.host_name_dest};
  for (int i = 0; i < columns.size(); ++i)
    table->setItem(row, i, new QTableWidgetItem(columns.at(i)));
  table->setSortingEnabled(sorting);
}
}

RulesForm::RulesForm(QWidget *parent, QList<Rule *> *_user_rules,
                     QList<Rule *> *_dyn_rules, NetLinkManager *mng,
                     UnixSemaphore *_sem_dyn_rules)
    : QWidget(parent), ui(new Ui::RulesForm) {
  ui->setupUi(this);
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

  nlManager = mng;
  sem_dyn_rules = _sem_dyn_rules;

  ui->tableWidget->setColumnHidden(0, true);
  // ui->tableWidget_2->setColumnHidden(0, true);

  fillUserGrid();
  fillDynamicGrid();
}

RulesForm::~RulesForm() { delete ui; }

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
}

void RulesForm::on_pushButton_clicked() {
  QList<Rule *> additions;
  AddRuleForm editor(this, &additions, nullptr);
  editor.setFixedSize(editor.size());
  editor.exec();
  status->clear();
  if (editor.okay_flag) {
    for (auto *r : additions) {
      if (isExist(r)) {
        QMessageBox::information(this, tr("Rules"), tr("The rule already exists!"));
        qDeleteAll(additions);
        return;
      }
    }
    if (DbManager::addRules(additions, nlManager)) {
      for (auto *r : additions) {
        const int row = ui->tableWidget->rowCount();
        ui->tableWidget->insertRow(row);
        writeRow(ui->tableWidget, row, *r);
        user_rules->append(r);
      }
      return;
    }
    status->setText(tr("Could not apply the new rules."));
  }
  qDeleteAll(additions);
}

void RulesForm::on_pushButton_2_clicked() {
  qDebug() << "EDITING";
  int cur_row = ui->tableWidget->currentRow();

  if (cur_row >= 0) {

    QString id_str = ui->tableWidget->item(cur_row, 0)->text();

    int id = id_str.toInt();

    Rule *rr;
    Rule *rule_to_edit = nullptr;

    foreach (rr, *user_rules) {
      if (rr->id_rule == id) {
        rule_to_edit = rr;
        break;
      }
    }

    if (!rule_to_edit)
      return;

    Rule edited = *rule_to_edit;
    AddRuleForm editor(nullptr, nullptr, &edited);
    auto *form = &editor;
    form->setWindowFlags(((form->windowFlags() | Qt::CustomizeWindowHint) &
                          ~Qt::WindowMaximizeButtonHint));
    form->setFixedSize(form->size());
    form->setModal(true);
    form->exec();

    if (form->okay_flag) {
      if (!isExist(&edited)) {
        if (DbManager::updateInDb(&edited, nlManager)) {
          *rule_to_edit = edited;
          writeRow(ui->tableWidget, cur_row, *rule_to_edit);
          status->clear();
        } else status->setText(tr("Could not apply the edit."));
      } else {
        qDebug() << "rule already exist!";
        QMessageBox msgBox;
        msgBox.setText("The rule already exists!");
        msgBox.exec();
      }
    }
  }
}

void RulesForm::on_pushButton_3_clicked() {
  qDebug() << "DELETING";
  int cur_row = ui->tableWidget->currentRow();

  if (cur_row >= 0) {
    QMessageBox msgBox;
    msgBox.setStandardButtons(QMessageBox::Ok | QMessageBox::Cancel);
    msgBox.setDefaultButton(QMessageBox::Ok);
    msgBox.setText("Are you sure to delete the rule #" +
                   QString::number(cur_row + 1) + "?");
    int ret = msgBox.exec();

    switch (ret) {
    case QMessageBox::Cancel:
      return;
      break;
    case QMessageBox::Ok: {

      QString id_str = ui->tableWidget->item(cur_row, 0)->text();
      int id = id_str.toInt();

      qDebug() << "DELETE OK";

      Rule *rr, *r = nullptr;

      foreach (rr, *user_rules) {
        if (rr->id_rule == id) {
          r = rr;
          break;
        }
      }

      if (!r)
        break;
      if (!DbManager::removeFromDb(r->id_rule, nlManager)) {
        status->setText(tr("Could not remove the rule."));
        return;
      }
      ui->tableWidget->removeRow(cur_row);
      user_rules->removeOne(r);
      delete r;
      status->clear();
    } break;
    default:
      break;
    }
  }
}

bool RulesForm::isExist(Rule *toCheck) {
  for (const Rule *r : *user_rules)
    if (r->id_rule != toCheck->id_rule && r->action == toCheck->action &&
        r->in_out == toCheck->in_out && r->proto == toCheck->proto &&
        r->ip_src == toCheck->ip_src && r->ip_dest == toCheck->ip_dest &&
        r->port_src == toCheck->port_src && r->port_dest == toCheck->port_dest)
      return true;
  return false;
}

void RulesForm::on_pushButton_6_clicked() {
  int cur_row = ui->tableWidget_2->currentRow();

  if (cur_row >= 0) {
    const qint64 id = -ui->tableWidget_2->item(cur_row, 0)->text().toLongLong();
    QMessageBox msgBox;
    msgBox.setStandardButtons(QMessageBox::Ok | QMessageBox::Cancel);
    msgBox.setDefaultButton(QMessageBox::Ok);
    msgBox.setText("Are you sure to delete the rule #" +
                   QString::number(cur_row + 1) + "?");
    int ret = msgBox.exec();

    switch (ret) {
    case QMessageBox::Cancel:
      return;
      break;
    case QMessageBox::Ok: {

      Rule *rr, *r = nullptr;

      foreach (rr, *dynamic_rules) {
        if (rr->id_rule == id) {
          r = rr;
          break;
        }
      }

      if (r) {
        if (nlManager && !nlManager->deleteRuleFromKernel(r)) {
          status->setText(tr("Could not remove the rule."));
          return;
        }
        status->clear();

        sem_dyn_rules->wait();
        dynamic_rules->removeOne(r);
        delete r;
        sem_dyn_rules->post();
        reloadDynamicRules();
        emit dynamicRuleRemoved(static_cast<int>(id));
      }
    } break;
    default:
      break;
    }
  }
}
