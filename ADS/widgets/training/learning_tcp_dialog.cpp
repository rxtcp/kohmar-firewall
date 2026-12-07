/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "learning_tcp_dialog.h"
#include "../../../Detection/application/detector_training.h"
#include "ui_learning_tcp_dialog.h"

using detection::LearnProtocol;

LearningTcpDialog::LearningTcpDialog(QWidget *parent, TcpTraining &training)
    : QDialog(parent), ui(new Ui::LearningTcpDialog), learned_protocol(int(LearnProtocol::Http)),
      training(training) {
  ui->setupUi(this);
  ui->pushButton->setEnabled(true);
  ui->pushButton_2->setEnabled(false);
}

void LearningTcpDialog::reject() {
  training.cancel();
  QDialog::reject();
}

LearningTcpDialog::~LearningTcpDialog() {
  training.cancel();
  delete ui;
}

void LearningTcpDialog::on_pushButton_clicked() {
  ui->pushButton->setEnabled(false);
  ui->pushButton_2->setEnabled(true);

  if (ui->radioButton->isChecked())
    learned_protocol = int(LearnProtocol::Http);

  if (ui->radioButton_2->isChecked())
    learned_protocol = int(LearnProtocol::Ftp);

  if (ui->radioButton_3->isChecked())
    learned_protocol = int(LearnProtocol::Ssh);

  if (ui->learnHttps->isChecked())
    learned_protocol = int(LearnProtocol::Https);
  if (ui->learnTelnet->isChecked())
    learned_protocol = int(LearnProtocol::Telnet);
  if (ui->radioButton_4->isChecked())
    learned_protocol = int(LearnProtocol::Other);

  setProtocolSelectionEnabled(false);
  training.start(learned_protocol);
}

void LearningTcpDialog::setProtocolSelectionEnabled(bool enabled) {
  for (auto *button : {ui->radioButton, ui->radioButton_2, ui->radioButton_3,
                       ui->radioButton_4, ui->learnHttps, ui->learnTelnet})
    button->setEnabled(enabled);
}

void LearningTcpDialog::on_pushButton_2_clicked() {
  const bool append = !ui->radioButton_5->isChecked();
  const auto saved = training.stopAndSave(append);
  if (saved.status == TcpTraining::SaveStatus::Insufficient) {
    ui->pushButton_2->setEnabled(false);
    ui->pushButton->setEnabled(true);
    setProtocolSelectionEnabled(true);
    QMessageBox::warning(this, tr("TCP training"),
        append ? tr("The training sample was not formed.")
               : tr("Record at least one TCP state transition before replacing the model."));
    return;
  }
  if (saved.status == TcpTraining::SaveStatus::Failed) {
    QMessageBox::warning(this, tr("TCP training"), saved.error);
    return;
  }
  QMessageBox::information(this, tr("TCP training"),
      tr("The training sample has been saved. Restart ADS to load it."));
  close();
}

void LearningTcpDialog::on_pushButton_3_clicked() {
  if (training.recording()) {
    QMessageBox msgBox;
    msgBox.setStandardButtons(QMessageBox::Ok | QMessageBox::Cancel);
    msgBox.setDefaultButton(QMessageBox::Ok);
    msgBox.setText("We are training! Do you really want to close?");
    int ret = msgBox.exec();

    switch (ret) {
    case QMessageBox::Cancel:
      return;
      break;
    case QMessageBox::Ok: {
      training.cancel();
      this->close();
    } break;
    default:
      return;
    }
  } else
    this->close();
}
