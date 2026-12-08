/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef LEARNING_TCP_DIALOG_H
#define LEARNING_TCP_DIALOG_H

#include "../../../Detection/domain/training_state.h"

#include <QDialog>
#include <QMessageBox>

class TcpTraining;

namespace Ui {
class LearningTcpDialog;
}

class LearningTcpDialog : public QDialog {
  Q_OBJECT

public:
  explicit LearningTcpDialog(QWidget *parent, TcpTraining &training);
  ~LearningTcpDialog();

  void reject() override;

private slots:
  void on_pushButton_clicked();
  void on_pushButton_2_clicked();
  void on_pushButton_3_clicked();

private:
  void setProtocolSelectionEnabled(bool enabled);
  Ui::LearningTcpDialog *ui;
  detection::LearnProtocol learnedProtocol = detection::LearnProtocol::Http;
  TcpTraining &training;
};

#endif // LEARNING_TCP_DIALOG_H
