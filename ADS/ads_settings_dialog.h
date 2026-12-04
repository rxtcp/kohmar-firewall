/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef ADS_SETTINGS_DIALOG_H
#define ADS_SETTINGS_DIALOG_H

#include "../Common/structs.h"
#include <QDialog>

struct TrainingParameters;

namespace Ui {
class AdsSettingsDialog;
}

class AdsSettingsDialog : public QDialog {
  Q_OBJECT

public:
  explicit AdsSettingsDialog(QWidget *parent,
                             UnixSemaphore *_sem_settings_tcp,
                             int *_tcp_depth, int *_tcp_limit,
                             bool *_tcp_gen_rules, int *_tcp_ports,
                             int *_flow_limit, bool *_flow_gen_rules,
                             int *_flow_max_packs, TrainingParameters *parameters = nullptr);
  ~AdsSettingsDialog();

private slots:
  void on_buttonBox_accepted();

private:
  Ui::AdsSettingsDialog *ui;
  TrainingParameters *training;
  int *tcp_depth;
  int *tcp_limit;
  int *tcp_ports;
  bool *tcp_gen_rules;

  int *flow_limit;
  int *flow_max_packs;
  bool *flow_gen_rules;

  UnixSemaphore *sem_settings_tcp;
};

#endif // ADS_SETTINGS_DIALOG_H
