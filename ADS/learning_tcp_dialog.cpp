/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "learning_tcp_dialog.h"
#include "../Common/ads_paths.h"
#include "ui_learning_tcp_dialog.h"
#include <QUuid>

LearningTcpDialog::LearningTcpDialog(QWidget *parent,
                                     PacksReceiver &receiver)
    : QDialog(parent), ui(new Ui::LearningTcpDialog), learned_protocol(LEARN_HTTP) {
  ui->setupUi(this);
  ui->pushButton->setEnabled(true);
  ui->pushButton_2->setEnabled(false);

  packs_receiver = &receiver;
  isLearn = false;
}

void LearningTcpDialog::cancelRecording() {
  if (isLearn) {
    packs_receiver->setIsLearnTcp(false, learned_protocol);
    packs_receiver->clearLearningStrings();
    isLearn = false;
  }
}

void LearningTcpDialog::reject() {
  cancelRecording();
  QDialog::reject();
}

LearningTcpDialog::~LearningTcpDialog() {
  cancelRecording();
  delete ui;
}

void LearningTcpDialog::on_pushButton_clicked() {
  ui->pushButton->setEnabled(false);
  ui->pushButton_2->setEnabled(true);

  if (ui->radioButton->isChecked())
    learned_protocol = LEARN_HTTP;

  if (ui->radioButton_2->isChecked())
    learned_protocol = LEARN_FTP;

  if (ui->radioButton_3->isChecked())
    learned_protocol = LEARN_SSH;

  if (ui->learnHttps->isChecked())
    learned_protocol = LEARN_HTTPS;
  if (ui->learnTelnet->isChecked())
    learned_protocol = LEARN_TELNET;
  if (ui->radioButton_4->isChecked())
    learned_protocol = LEARN_OTHER;

  setProtocolSelectionEnabled(false);
  isLearn = true;
  packs_receiver->setIsLearnTcp(true, learned_protocol);
}

void LearningTcpDialog::setProtocolSelectionEnabled(bool enabled) {
  for (auto *button : {ui->radioButton, ui->radioButton_2, ui->radioButton_3,
                       ui->radioButton_4, ui->learnHttps, ui->learnTelnet})
    button->setEnabled(enabled);
}

void LearningTcpDialog::on_pushButton_2_clicked() {
  int max_len = 0;
  isLearn = false;
  packs_receiver->setIsLearnTcp(false, learned_protocol);
  const auto strings = packs_receiver->getLearningStrings(learned_protocol, &max_len);
  const bool append = !ui->radioButton_5->isChecked();
  if (max_len < (append ? 1 : 2)) {
    ui->pushButton_2->setEnabled(false);
    ui->pushButton->setEnabled(true);
    setProtocolSelectionEnabled(true);
    QMessageBox::warning(this, tr("TCP training"),
        append ? tr("The training sample was not formed.")
               : tr("Record at least one TCP state transition before replacing the model."));
    return;
  }

  const QString name = learned_protocol == LEARN_HTTP ? "http.samples" :
                       learned_protocol == LEARN_FTP ? "ftp.samples" :
                       learned_protocol == LEARN_SSH ? "ssh.samples" :
                       learned_protocol == LEARN_HTTPS ? "https.samples" :
                       learned_protocol == LEARN_TELNET ? "telnet.samples" : "common.samples";
  QString error;
  const auto epoch = append ? QString() : QUuid::createUuid().toString(QUuid::WithoutBraces);
  if (!Samples::save(AdsPaths::file(name), strings, append, error, epoch)) {
    QMessageBox::warning(this, tr("TCP training"), error);
    return;
  }
  packs_receiver->clearLearningStrings();
  QMessageBox::information(this, tr("TCP training"),
      tr("The training sample has been saved. Restart ADS to load it."));
  close();
}

void LearningTcpDialog::on_pushButton_3_clicked() {
  if (isLearn) {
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
      isLearn = false;
      packs_receiver->setIsLearnTcp(false, learned_protocol);
      packs_receiver->clearLearningStrings();
      this->close();
    } break;
    default:
      return;
    }
  } else
    this->close();
}
