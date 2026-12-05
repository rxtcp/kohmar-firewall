/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "addruleform.h"
#include "../Common/adressresolver.h"
#include "../Common/structs.h"
#include "ui_addruleform.h"

#include <QMessageBox>
#include <QThread>
#include <QUrl>
#include <arpa/inet.h>
#include <memory>

AddRuleForm::AddRuleForm(QWidget *parent, QList<Rule *> *_list, Rule *_rule)
    : QDialog(parent), ui(new Ui::AddRuleForm), rule(_rule), rList(_list) {
  ui->setupUi(this);

  if (!rule) {
    setWindowTitle(tr("Add a rule"));
  } else {
    setWindowTitle(tr("Modify a rule"));

    if (rule->in_out == 1)
      ui->comboBoxTrafficType->setCurrentIndex(0);
    else
      ui->comboBoxTrafficType->setCurrentIndex(1);

    if (rule->ip_src != "-") {
      ui->lineEditSrcAddr->setText(rule->ip_src);
      ui->checkBoxSrcAdrAny->setChecked(false);
    } else {
      ui->lineEditSrcAddr->setEnabled(false);
      ui->checkBoxSrcAdrAny->setChecked(true);
    }

    if (rule->ip_dest != "-") {
      ui->lineEditDstAddr->setText(rule->ip_dest);
      ui->checkBoxDstAAny->setChecked(false);
    } else {
      ui->lineEditDstAddr->setEnabled(false);
      ui->checkBoxDstAAny->setChecked(true);
    }

    if (rule->port_src != -1) {
      ui->spinBoxSrcPort->setValue(rule->port_src);
      ui->checkBoxSrcPortAny->setChecked(false);
    } else {
      ui->spinBoxSrcPort->setEnabled(false);
      ui->checkBoxSrcPortAny->setChecked(true);
    }

    if (rule->port_dest != -1) {
      ui->spinBoxDstPort->setValue(rule->port_dest);
      ui->checkBoxDstPortAny->setChecked(false);
    } else {
      ui->spinBoxDstPort->setEnabled(false);
      ui->checkBoxDstPortAny->setChecked(true);
    }

    ui->comboBoxProtocol->setCurrentIndex(rule->proto);
    ui->comboBoxAction->setCurrentIndex(rule->action);
  }
}

AddRuleForm::~AddRuleForm() { delete ui; }

namespace {
bool isLiteral(const QString &address) {
  in_addr ipv4{};
  return address == "-" || inet_pton(AF_INET, address.toLatin1().constData(), &ipv4) == 1;
}

std::optional<QStringList> resolveEndpoint(const QString &address, bool name) {
  if (!name)
    return QStringList{address};
  const auto resolved = AdressResolver::resolve(address);
  if (!resolved)
    return std::nullopt;
  QStringList rows;
  for (const auto &ip : *resolved)
    rows.append(ip.toString());
  return rows;
}

Rule readRuleFields(const Ui::AddRuleForm &form, const Rule *existing) {
  Rule candidate = existing ? *existing : Rule{};
  candidate.in_out = form.comboBoxTrafficType->currentIndex() == 0 ? 1 : 2;
  candidate.port_src = form.checkBoxSrcPortAny->isChecked() ? -1 : form.spinBoxSrcPort->value();
  candidate.port_dest = form.checkBoxDstPortAny->isChecked() ? -1 : form.spinBoxDstPort->value();
  candidate.proto = form.comboBoxProtocol->currentIndex();
  candidate.action = form.comboBoxAction->currentIndex();
  candidate.ip_src =
      form.checkBoxSrcAdrAny->isChecked() ? QStringLiteral("-") : form.lineEditSrcAddr->text().trimmed();
  candidate.ip_dest =
      form.checkBoxDstAAny->isChecked() ? QStringLiteral("-") : form.lineEditDstAddr->text().trimmed();
  return candidate;
}

struct LookupResult {
  std::optional<QStringList> sources;
  std::optional<QStringList> destinations;
};
}

void AddRuleForm::setLookupPending(bool pending) {
  for (auto *control : QList<QWidget *>{ui->pushButtonOk, ui->comboBoxTrafficType, ui->comboBoxProtocol,
                                        ui->comboBoxAction, ui->checkBoxSrcAdrAny, ui->checkBoxDstAAny,
                                        ui->checkBoxSrcPortAny, ui->checkBoxDstPortAny})
    control->setEnabled(!pending);
  ui->lineEditSrcAddr->setEnabled(!pending && !ui->checkBoxSrcAdrAny->isChecked());
  ui->lineEditDstAddr->setEnabled(!pending && !ui->checkBoxDstAAny->isChecked());
  ui->spinBoxSrcPort->setEnabled(!pending && !ui->checkBoxSrcPortAny->isChecked());
  ui->spinBoxDstPort->setEnabled(!pending && !ui->checkBoxDstPortAny->isChecked());
}

void AddRuleForm::acceptRule(const Rule &candidate, const QStringList &sources,
                             const QStringList &destinations) {
  if (rule) {
    *rule = candidate;
  } else {
    if (!rList)
      return;
    if (sources.size() > ADS_MAX_SAVED_RULES / destinations.size()) {
      QMessageBox::information(this, tr("Rules"), tr("The name resolves to too many address pairs."));
      return;
    }
    for (const auto &source : sources) {
      for (const auto &destination : destinations) {
        auto *entry = new Rule(candidate);
        entry->ip_src = source;
        entry->ip_dest = destination;
        rList->append(entry);
      }
    }
  }
  okay_flag = true;
  accept();
}

void AddRuleForm::on_pushButtonOk_clicked() {
  auto candidate = readRuleFields(*ui, rule);
  if (candidate.proto == 3 && (candidate.port_src != -1 || candidate.port_dest != -1)) {
    QMessageBox::information(this, tr("Rules"), tr("Choose Any for both ports in an ICMP rule."));
    return;
  }

  const bool sourceName = !isLiteral(candidate.ip_src), destinationName = !isLiteral(candidate.ip_dest);
  if (sourceName && (rule || QUrl::fromUserInput(candidate.ip_src).isEmpty())) {
    QMessageBox::information(this, tr("Rules"), rule ? tr("Source IP specified is incorrect! (when changing, only "
                                                        "the IP address can be specified)")
                                                    : tr("Source address is incorrect!"));
    return;
  }
  if (destinationName && (rule || QUrl::fromUserInput(candidate.ip_dest).isEmpty())) {
    QMessageBox::information(this, tr("Rules"), rule ? tr("Dst IP specified is incorrect! (when changing, only "
                                                        "the IP address can be specified)")
                                                    : tr("Dst address is incorrect!"));
    return;
  }
  if (!rule) {
    candidate.host_name_src = sourceName ? candidate.ip_src : QStringLiteral("-");
    candidate.host_name_dest = destinationName ? candidate.ip_dest : QStringLiteral("-");
  }
  if (!sourceName && !destinationName) {
    acceptRule(candidate, {candidate.ip_src}, {candidate.ip_dest});
    return;
  }

  setLookupPending(true);
  auto resolved = std::make_shared<LookupResult>();
  // The DNS thread owns its input, so closing the editor does not wait for DNS.
  auto *lookup = QThread::create([resolved, candidate, sourceName, destinationName] {
    resolved->sources = resolveEndpoint(candidate.ip_src, sourceName);
    if (resolved->sources && !resolved->sources->isEmpty())
      resolved->destinations = resolveEndpoint(candidate.ip_dest, destinationName);
  });
  connect(lookup, &QThread::finished, this, [this, resolved, candidate, lookup] {
    lookup->wait();
    setLookupPending(false);
    if (!resolved->sources || resolved->sources->isEmpty()) {
      QMessageBox::information(this, tr("Rules"), resolved->sources ? tr("Source address: no such address!")
          : tr("Source address could not be resolved. Try again."));
    } else if (!resolved->destinations || resolved->destinations->isEmpty()) {
      QMessageBox::information(this, tr("Rules"), resolved->destinations ? tr("Dst address: no such address!")
          : tr("Destination address could not be resolved. Try again."));
    } else {
      acceptRule(candidate, *resolved->sources, *resolved->destinations);
    }
  }, Qt::QueuedConnection);
  connect(lookup, &QThread::finished, lookup, &QObject::deleteLater);
  lookup->start();
}

void AddRuleForm::on_pushButtonCancel_clicked() {
  okay_flag = false;
  reject();
}

void AddRuleForm::on_checkBoxSrcAdrAny_clicked() {
  if (ui->checkBoxSrcAdrAny->isChecked())
    ui->lineEditSrcAddr->setEnabled(false);
  else
    ui->lineEditSrcAddr->setEnabled(true);
}

void AddRuleForm::on_checkBoxDstAAny_clicked() {
  if (ui->checkBoxDstAAny->isChecked())
    ui->lineEditDstAddr->setEnabled(false);
  else
    ui->lineEditDstAddr->setEnabled(true);
}

void AddRuleForm::on_checkBoxSrcPortAny_clicked() {
  if (ui->checkBoxSrcPortAny->isChecked())
    ui->spinBoxSrcPort->setEnabled(false);
  else
    ui->spinBoxSrcPort->setEnabled(true);
}

void AddRuleForm::on_checkBoxDstPortAny_clicked() {
  if (ui->checkBoxDstPortAny->isChecked())
    ui->spinBoxDstPort->setEnabled(false);
  else
    ui->spinBoxDstPort->setEnabled(true);
}
