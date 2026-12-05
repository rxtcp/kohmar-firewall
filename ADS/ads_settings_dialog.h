/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef ADS_SETTINGS_DIALOG_H
#define ADS_SETTINGS_DIALOG_H

#include <QDialog>

namespace detection {
struct Settings;
}

namespace Ui {
class AdsSettingsDialog;
}

class AdsSettingsDialog : public QDialog {
  Q_OBJECT

public:
  AdsSettingsDialog(QWidget *parent, detection::Settings &settings, int maximumFlowWindow);
  ~AdsSettingsDialog();

private slots:
  void on_buttonBox_accepted();

private:
  Ui::AdsSettingsDialog *ui;
  detection::Settings &settings;
};

#endif // ADS_SETTINGS_DIALOG_H
