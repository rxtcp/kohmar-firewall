/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include <QMainWindow>
#include <QPointer>

#include "../../Runtime/application.h"
#include <memory>

class AnomalyTcpFrame;
class QLabel;
class QTableWidget;
class FirewallRulesView;
namespace experiments {
class ExperimentsWindow;
}

namespace Ui {
class MainWindow;
}

class MainWindow : public QMainWindow {
  Q_OBJECT

public:
  explicit MainWindow(QWidget *parent, AdsApplication &application);
  ~MainWindow();

signals:
  void settingsApplied();

protected:
  void closeEvent(QCloseEvent *event) override;

private slots:
  void showRulesForm();
  void learnTcp();
  void learnFlow();
  void showSettings();
  void run_pause_firewall();
  void showAbout();
  void on_pushButtonFalseAlarm_clicked();
  void on_pushButtonFalseAlarmFlow_clicked();
  void on_tableWidgetSOM_cellClicked(int row, int column);

private:
  Ui::MainWindow *ui;
  AdsApplication &application;
  std::unique_ptr<FirewallRulesView> firewallRules;
  experiments::ExperimentsWindow *experimentsWindow = nullptr;
  bool closeAfterExperiments = false;
  void refreshSomColors();
  void showRegisteredAlert(const AnomalyProcessing::DetectorAlert &update);
  void correctAlert(QTableWidget &table, bool flow);
  QLabel *flowModelStatus = nullptr;
  QTableWidget *registeredAlerts = nullptr;

  AnomalyTcpFrame *tcp_anomaly_frame;
  AnomalyTcpFrame *flow_anomaly_frame;

};

#endif // MAINWINDOW_H
