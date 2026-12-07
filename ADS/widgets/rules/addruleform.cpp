/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "addruleform.h"
#include "../../../Platform/qt/background_task.h"
#include "ui_addruleform.h"

#include <QMessageBox>
#include <QUrl>
#include <arpa/inet.h>
#include <QHostAddress>
#include <utility>

AddRuleForm::AddRuleForm(QWidget *parent, const PolicyOperations &policy,
                         std::optional<policy::EditRule> editing)
    : QDialog(parent), ui(new Ui::AddRuleForm), policy(policy), editing(std::move(editing)) {
  ui->setupUi(this);
  setWindowTitle(this->editing ? tr("Modify a rule") : tr("Add a rule"));
  if (!this->editing)
    return;

  const auto &match = this->editing->criteria.match;
  ui->comboBoxTrafficType->setCurrentIndex(match.direction == policy::Direction::Input ? 0 : 1);
  ui->comboBoxProtocol->setCurrentIndex(static_cast<int>(match.protocol));
  ui->comboBoxAction->setCurrentIndex(static_cast<int>(match.verdict));

  const auto setAddress = [](QLineEdit &field, QCheckBox &wildcard, std::optional<std::uint32_t> address) {
    if (address)
      field.setText(QHostAddress(*address).toString());
    field.setEnabled(address.has_value());
    wildcard.setChecked(!address);
  };
  setAddress(*ui->lineEditSrcAddr, *ui->checkBoxSrcAdrAny, match.source);
  setAddress(*ui->lineEditDstAddr, *ui->checkBoxDstAAny, match.destination);
  const auto setPort = [](QSpinBox &field, QCheckBox &wildcard, std::optional<std::uint16_t> port) {
    if (port)
      field.setValue(*port);
    field.setEnabled(port.has_value());
    wildcard.setChecked(!port);
  };
  setPort(*ui->spinBoxSrcPort, *ui->checkBoxSrcPortAny, match.sourcePort);
  setPort(*ui->spinBoxDstPort, *ui->checkBoxDstPortAny, match.destinationPort);
}

AddRuleForm::~AddRuleForm() { delete ui; }

namespace {
std::optional<std::uint32_t> literalAddress(const QString &address) {
  in_addr ipv4{};
  if (inet_pton(AF_INET, address.toLatin1().constData(), &ipv4) != 1)
    return std::nullopt;
  return ntohl(ipv4.s_addr);
}
} // namespace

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

void AddRuleForm::finishCreation(const PolicyOperations::PreparedRules &result) {
  using Error = policy::RuleChangeError;
  if (const auto *error = std::get_if<Error>(&result)) {
    QString message;
    switch (*error) {
    case Error::SourceHasNoAddress:
      message = tr("Source address: no such address!");
      break;
    case Error::DestinationHasNoAddress:
      message = tr("Dst address: no such address!");
      break;
    case Error::SourceLookupFailed:
      message = tr("Source address could not be resolved. Try again.");
      break;
    case Error::DestinationLookupFailed:
      message = tr("Destination address could not be resolved. Try again.");
      break;
    case Error::DnsBudgetExceeded:
      message = tr("DNS lookup exceeded the time or request limit. Submit fewer names at a time.");
      break;
    case Error::DnsBusy:
      message = tr("The DNS resolver is busy. Try again.");
      break;
    case Error::RuleLimit:
      message = tr("The name resolves to too many address pairs.");
      break;
    default:
      message = tr("Could not apply the new rules.");
      break;
    }
    QMessageBox::information(this, tr("Rules"), message);
    return;
  }
  additions = std::get<QList<policy::CreateRule>>(result);
  accept();
}

void AddRuleForm::on_pushButtonOk_clicked() {
  const auto source =
      ui->checkBoxSrcAdrAny->isChecked() ? QStringLiteral("-") : ui->lineEditSrcAddr->text().trimmed();
  const auto destination =
      ui->checkBoxDstAAny->isChecked() ? QStringLiteral("-") : ui->lineEditDstAddr->text().trimmed();
  const auto port = [](const QCheckBox &wildcard, const QSpinBox &field) -> std::optional<std::uint16_t> {
    return wildcard.isChecked() ? std::nullopt : std::optional<std::uint16_t>(field.value());
  };
  const policy::RuleMatch match{ui->comboBoxTrafficType->currentIndex() == 0 ? policy::Direction::Input
                                                                             : policy::Direction::Output,
                                literalAddress(source),
                                literalAddress(destination),
                                port(*ui->checkBoxSrcPortAny, *ui->spinBoxSrcPort),
                                port(*ui->checkBoxDstPortAny, *ui->spinBoxDstPort),
                                static_cast<policy::Protocol>(ui->comboBoxProtocol->currentIndex()),
                                static_cast<policy::Verdict>(ui->comboBoxAction->currentIndex())};
  if (match.protocol == policy::Protocol::Icmp && (match.sourcePort || match.destinationPort)) {
    QMessageBox::information(this, tr("Rules"), tr("Choose Any for both ports in an ICMP rule."));
    return;
  }

  const bool sourceName = source != "-" && !match.source;
  const bool destinationName = destination != "-" && !match.destination;
  if (sourceName && (editing || QUrl::fromUserInput(source).isEmpty())) {
    QMessageBox::information(this, tr("Rules"),
                             editing ? tr("Source IP specified is incorrect! (when changing, only "
                                          "the IP address can be specified)")
                                     : tr("Source address is incorrect!"));
    return;
  }
  if (destinationName && (editing || QUrl::fromUserInput(destination).isEmpty())) {
    QMessageBox::information(this, tr("Rules"),
                             editing ? tr("Dst IP specified is incorrect! (when changing, only "
                                          "the IP address can be specified)")
                                     : tr("Dst address is incorrect!"));
    return;
  }
  if (editing) {
    editing->criteria.match = match;
    accept();
    return;
  }

  const policy::CreateRule criteria{match, sourceName ? source : QStringLiteral("-"),
                                    destinationName ? destination : QStringLiteral("-")};
  if (!sourceName && !destinationName) {
    finishCreation(policy.prepareCreation({criteria}));
    return;
  }

  setLookupPending(true);
  BackgroundTask::startDetached(
      this, [operations = policy, criteria] { return operations.prepareCreation({criteria}); },
      [this](const std::optional<PolicyOperations::PreparedRules> &result) {
        setLookupPending(false);
        finishCreation(result.value_or(policy::RuleChangeError::Storage));
      });
}

void AddRuleForm::on_pushButtonCancel_clicked() { reject(); }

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
