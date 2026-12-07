/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "ads_settings_dialog.h"
#include "../../../Detection/domain/reaction_target.h"
#include "../../../Detection/domain/training_state.h"
#include "ui_ads_settings_dialog.h"

AdsSettingsDialog::AdsSettingsDialog(QWidget *parent, detection::Settings &settings, int maximumFlowWindow)
    : QDialog(parent), ui(new Ui::AdsSettingsDialog), settings(settings) {
  using namespace detection;
  ui->setupUi(this);
  const auto &training = settings.training;
  ui->doubleSpinBoxAddCoeff->setRange(tcpFeedbackRange.minimum, tcpFeedbackRange.maximum);
  ui->spinBoxTrainingIt->setRange(somIterationsRange.minimum, somIterationsRange.maximum);
  ui->doubleSpinBoxInitTrainCoeff->setRange(somRateRange.minimum, somRateRange.maximum);
  ui->spinBoxModRadius->setRange(somRadiusRange.minimum, somRadiusRange.maximum);
  ui->doubleSpinBoxAddCoeff->setValue(training.tcpFeedback);
  ui->spinBoxTrainingIt->setValue(training.somIterations);
  ui->doubleSpinBoxInitTrainCoeff->setValue(training.somRate);
  ui->spinBoxModRadius->setValue(training.somRadius);

  ui->spinBoxDepth->setRange(tcpDepthRange.minimum, tcpDepthRange.maximum);
  ui->spinBoxDepth->setValue(settings.tcpDepth);
  ui->spinBoxAnomalyThr->setMinimum(detection::minimumTcpThreshold);
  ui->spinBoxAnomalyThr->setValue(settings.tcpThreshold);
  ui->checkBoxTCPGenRule->setChecked(settings.tcpRules);

  ui->spinBoxStreamSize->setRange(detection::minimumFlowWindow, maximumFlowWindow);
  ui->spinBoxStreamSize->setValue(settings.flowWindow);
  ui->spinBoxFlowAnomTh->setRange(flowThresholdRange.minimum, flowThresholdRange.maximum);
  ui->spinBoxFlowAnomTh->setValue(settings.flowThreshold);
  ui->checkBoxGenRuleFlow->setChecked(settings.flowRules);

  if (settings.tcpDropPorts == int(detection::TcpReactionPorts::Any))
    ui->radioButtonBlockAll->setChecked(true);
  else if (settings.tcpDropPorts == int(detection::TcpReactionPorts::Source))
    ui->radioButtonBlockOut->setChecked(true);
  else if (settings.tcpDropPorts == int(detection::TcpReactionPorts::Destination))
    ui->radioButtonBlockInc->setChecked(true);
}

AdsSettingsDialog::~AdsSettingsDialog() { delete ui; }

void AdsSettingsDialog::on_buttonBox_accepted() {
  auto &training = settings.training;
  training.tcpFeedback = ui->doubleSpinBoxAddCoeff->value();
  training.somIterations = ui->spinBoxTrainingIt->value();
  training.somRate = ui->doubleSpinBoxInitTrainCoeff->value();
  training.somRadius = ui->spinBoxModRadius->value();
  settings.tcpDepth = ui->spinBoxDepth->value();
  settings.tcpThreshold = ui->spinBoxAnomalyThr->value();
  settings.tcpRules = ui->checkBoxTCPGenRule->isChecked();

  settings.flowRules = ui->checkBoxGenRuleFlow->isChecked();
  settings.flowThreshold = ui->spinBoxFlowAnomTh->value();
  settings.flowWindow = ui->spinBoxStreamSize->value();

  if (ui->radioButtonBlockAll->isChecked())
    settings.tcpDropPorts = int(detection::TcpReactionPorts::Any);
  else if (ui->radioButtonBlockOut->isChecked())
    settings.tcpDropPorts = int(detection::TcpReactionPorts::Source);
  if (ui->radioButtonBlockInc->isChecked())
    settings.tcpDropPorts = int(detection::TcpReactionPorts::Destination);
}
