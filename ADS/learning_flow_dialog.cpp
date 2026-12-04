/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "learning_flow_dialog.h"
#include "../Common/ads_paths.h"
#include "ui_learning_flow_dialog.h"

LearningFlowDialog::LearningFlowDialog(QWidget *parent,
                                       PacksReceiver &receiver)
    : QDialog(parent), ui(new Ui::LearningFlowDialog) {
  ui->setupUi(this);

  ui->pushButton->setEnabled(true);
  ui->pushButton_2->setEnabled(false);
  ui->pushButton_3->setEnabled(false);

  packs_receiver = &receiver;
  isLearn = false;
}

void LearningFlowDialog::cancelRecording() {
  if (isLearn) {
    packs_receiver->setIsLearnFlow(false);
    packs_receiver->clearFlowLearningSamples();
    isLearn = false;
  }
}

void LearningFlowDialog::reject() {
  cancelRecording();
  QDialog::reject();
}

LearningFlowDialog::~LearningFlowDialog() {
  cancelRecording();
  qDeleteAll(samples);
  delete ui;
}

void LearningFlowDialog::on_pushButton_clicked() {
  ui->pushButton->setEnabled(false);
  ui->pushButton_2->setEnabled(true);
  ui->horizontalSlider->setEnabled(false);
  cur_anomaly_level = ui->horizontalSlider->value();
  isLearn = true;
  packs_receiver->setCurFlowAnomaly(cur_anomaly_level);
  packs_receiver->setIsLearnFlow(true);
}

void LearningFlowDialog::on_pushButton_2_clicked() {
  ui->pushButton_2->setEnabled(false);

  isLearn = false;
  packs_receiver->setIsLearnFlow(false);

  QList<SampleSom *> cur_samples =
      packs_receiver->getFlowLearningSamplesFromQueue();

  bool skipped = packs_receiver->droppedFlowLearningSamples() != 0;
  for (auto *sample : cur_samples) {
    if (samples.size() < SampleSom::maximumTrainingRecords) {
      samples.append(sample);
    } else {
      delete sample;
      skipped = true;
    }
  }

  ui->pushButton->setEnabled(true);
  ui->pushButton_3->setEnabled(true);
  ui->horizontalSlider->setEnabled(true);
  if (skipped)
    QMessageBox::information(this, tr("Flow training"), tr("The recording reached its sample limit."));
}

void LearningFlowDialog::on_pushButton_3_clicked() {
  QMessageBox msgBox;
  QString error;
  if (!SampleSom::save(AdsPaths::file("flow.samples"), samples, packs_receiver->sampleReferenceWindow(),
                       !ui->radioButton_5->isChecked(), false, error)) {
    msgBox.setText(error);
    msgBox.exec();
    return;
  }
  qDeleteAll(samples);
  samples.clear();

  msgBox.setText(
      "The training set has been saved!\nFor the changes to take effect, "
      "\nyou need to restart the program!");
  msgBox.exec();
  this->close();
}

void LearningFlowDialog::on_pushButton_4_clicked() {
  if (isLearn) {
    QMessageBox msgBox;
    msgBox.setStandardButtons(QMessageBox::Ok | QMessageBox::Cancel);
    msgBox.setDefaultButton(QMessageBox::Ok);
    msgBox.setText("We are training now! Do you really want to close?");
    int ret = msgBox.exec();

    switch (ret) {
    case QMessageBox::Cancel:
      return;
      break;
    case QMessageBox::Ok: {
      isLearn = false;
      packs_receiver->setIsLearnFlow(false);
      packs_receiver->clearFlowLearningSamples();
      this->close();
    } break;
    default:
      return;
    }
  } else
    this->close();
}

void LearningFlowDialog::on_horizontalSlider_valueChanged(int value) {
  ui->label_5->setText(QString::number(value));
}
