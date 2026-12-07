/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "learning_flow_dialog.h"
#include "../../../Detection/application/detector_training.h"
#include "ui_learning_flow_dialog.h"

LearningFlowDialog::LearningFlowDialog(QWidget *parent, FlowTraining &training)
    : QDialog(parent), ui(new Ui::LearningFlowDialog), training(training) {
  ui->setupUi(this);

  ui->pushButton->setEnabled(true);
  ui->pushButton_2->setEnabled(false);
  ui->pushButton_3->setEnabled(false);
}

void LearningFlowDialog::reject() {
  training.cancel();
  QDialog::reject();
}

LearningFlowDialog::~LearningFlowDialog() {
  training.cancel();
  delete ui;
}

void LearningFlowDialog::on_pushButton_clicked() {
  ui->pushButton->setEnabled(false);
  ui->pushButton_2->setEnabled(true);
  ui->horizontalSlider->setEnabled(false);
  training.start(ui->horizontalSlider->value());
}

void LearningFlowDialog::on_pushButton_2_clicked() {
  ui->pushButton_2->setEnabled(false);

  const bool skipped = training.stop();

  ui->pushButton->setEnabled(true);
  ui->pushButton_3->setEnabled(true);
  ui->horizontalSlider->setEnabled(true);
  if (skipped)
    QMessageBox::information(this, tr("Flow training"), tr("The recording reached its sample limit."));
}

void LearningFlowDialog::on_pushButton_3_clicked() {
  QMessageBox msgBox;
  if (const auto error = training.save(!ui->radioButton_5->isChecked())) {
    msgBox.setText(*error);
    msgBox.exec();
    return;
  }

  msgBox.setText(
      "The training set has been saved!\nFor the changes to take effect, "
      "\nyou need to restart the program!");
  msgBox.exec();
  this->close();
}

void LearningFlowDialog::on_pushButton_4_clicked() {
  if (training.recording()) {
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
      training.cancel();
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
