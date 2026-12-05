/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include <QMainWindow>
#include <QPointer>

#include "../Runtime/application.h"
#include "../Common/policy_rule.h"

class AnomalyTcpFrame;
class QLabel;
class QTableWidget;
class RulesForm;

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
  QList<Rule *> *user_rules;
  AdsApplication &application;
  void refreshSomColors();
  void updateSavedPolicy(const std::optional<PolicyOperations::SavedPolicy> &result);
  void updateFirewall(const std::optional<PolicyOperations::FirewallView> &inspection, bool changed);
  void updateFirewallView(std::optional<policy::FilterState> status,
                          const std::optional<policy::AppliedPolicy> &saved);
  void refreshVisibleRules();
  void showRegisteredAlert(const AnomalyProcessing::DetectorAlert &update);
  void correctAlert(QTableWidget &table, bool flow);
  std::optional<policy::FilterState> firewallSnapshot;
  std::optional<QList<Rule>> installedSavedRules;
  QLabel *firewallStatus = nullptr;
  QLabel *flowModelStatus = nullptr;
  QTableWidget *registeredAlerts = nullptr;
  QPointer<RulesForm> rulesForm;
  bool run_pause;

  AnomalyTcpFrame *tcp_anomaly_frame;
  AnomalyTcpFrame *flow_anomaly_frame;

};

#endif // MAINWINDOW_H
