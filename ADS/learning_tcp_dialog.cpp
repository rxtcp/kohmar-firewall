/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "learning_tcp_dialog.h"
#include "../Common/ads_paths.h"
#include "ui_learning_tcp_dialog.h"

LearningTcpDialog::LearningTcpDialog(QWidget *parent,
                                     PacksReceiver *_packs_receiver)
    : QDialog(parent), ui(new Ui::LearningTcpDialog), learned_protocol(LEARN_HTTP) {
  ui->setupUi(this);
  ui->pushButton->setEnabled(true);
  ui->pushButton_2->setEnabled(false);

  packs_receiver = _packs_receiver;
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

  if (ui->radioButton_4->isChecked())
    learned_protocol = LEARN_ALL;

  if (isLearn == false) {
    isLearn = true;
    packs_receiver->setIsLearnTcp(true, learned_protocol);
  } else {
  }
}

void LearningTcpDialog::on_pushButton_2_clicked() {
  int max_len = 0;
  isLearn = false;
  packs_receiver->setIsLearnTcp(false, learned_protocol);
  const auto strings = packs_receiver->getLearningStrings(learned_protocol, &max_len);
  if (!max_len) {
    ui->pushButton_2->setEnabled(false);
    ui->pushButton->setEnabled(true);
    QMessageBox::warning(this, tr("TCP training"), tr("The training sample was not formed!"));
    return;
  }

  const QString name = learned_protocol == LEARN_HTTP ? "http.samples" :
                       learned_protocol == LEARN_FTP ? "ftp.samples" :
                       learned_protocol == LEARN_SSH ? "ssh.samples" : "common.samples";
  QString error;
  if (!Samples::save(AdsPaths::file(name), strings, !ui->radioButton_5->isChecked(), error)) {
    QMessageBox::warning(this, tr("TCP training"), error);
    return;
  }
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
