/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include <QGridLayout>
#include <QMainWindow>
#include <QMessageBox>
#include <QPointer>

#include <stdio.h>
#include <string.h>

#include "ads_settings_dialog.h"
#include "anomaly_frame.h"
#include "anomaly_processing.h"
#include "detector_training.h"
#include "learning_flow_dialog.h"
#include "learning_tcp_dialog.h"
#include "policy_operations.h"
#include "rulesform.h"

#include "anomaly_reader_flow.h"
#include "anomaly_reader_tcp.h"
#include "automatic_rules.h"

#include "../Common/netlinkmanager.h"
#include "../Common/packsreceiver.h"
#include "../Common/structs.h"
//#include "../Common/ConnectionTree.h"
//#include "../Common/adressresolver.h"

namespace Ui {
class MainWindow;
}

class MainWindow : public QMainWindow {
  Q_OBJECT

public:
  explicit MainWindow(QWidget *parent, NetLinkManager *mng, PacksReceiver &receiver);
  ~MainWindow();

signals:
  void savedPolicyRefreshed();
  void settingsApplied();

private slots:
  void showRulesForm();
  void learnTcp();
  void learnFlow();
  void showSettings();
  void run_pause_firewall();
  void refreshSavedPolicy();
  void refreshFirewallStatus();
  void showAbout();
  void on_MainWindow_destroyed();
  void on_pushButtonFalseAlarm_clicked();
  void on_pushButtonFalseAlarmFlow_clicked();
  void on_tableWidgetSOM_cellClicked(int row, int column);

private:
  Ui::MainWindow *ui;
  // QSqlDatabase dBase;
  QList<Rule *> *user_rules;
  QList<Rule *> *ads_rules;
  PacksReceiver *packs_receiver;
  PolicyOperations policy;
  void refreshSomColors();
  void synchronizePolicy(bool refreshNames);
  void updateFirewallView(std::optional<AdsFirewallState> status, std::optional<QList<Rule>> saved);
  void refreshVisibleRules();
  void correctAlert(QTableWidget &table, bool flow);
  std::optional<AdsFirewallState> firewallSnapshot;
  std::optional<QList<Rule>> installedSavedRules;
  std::optional<bool> queuedFirewallAction;
  QLabel *firewallStatus = nullptr;
  QLabel *flowModelStatus = nullptr;
  QPointer<RulesForm> rulesForm;
  BackgroundTask policyRefresh;
  BackgroundTask firewallRefresh;
  DetectionSettings detectionSettings;
  bool policyPending = false;
  bool ruleOperation = false;
  bool run_pause;

  AnomalyReaderTcp *tcp_anomaly_reader;
  AnomalyReaderFlow *flow_anomaly_reader;

  AnomalyTcpFrame *tcp_anomaly_frame;
  AnomalyTcpFrame *flow_anomaly_frame;
  QGridLayout *tcp_layout;

  UnixSemaphore *sem_dynamic_rules;

  int id_rule_dynamic;
  std::unique_ptr<AutomaticRules> automaticRules;
  std::unique_ptr<AnomalyProcessing> anomalyProcessing;
};

#endif // MAINWINDOW_H
