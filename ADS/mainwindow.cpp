/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "mainwindow.h"
#include "alert_table.h"
#include "automatic_rule_table.h"
#include "../Common/ads_paths.h"
#include "background_task.h"
#include "ui_mainwindow.h"

#include <QFileInfo>
#include <QApplication>
#include <QScrollArea>
#include <QHeaderView>
#include <QStatusBar>
#include <algorithm>
#include <limits>

MainWindow::MainWindow(QWidget *parent, NetLinkManager *mng, PacksReceiver &receiver)
    : QMainWindow(parent), ui(new Ui::MainWindow), packs_receiver(&receiver), policy(mng),
      detectionSettings(receiver) {
  qDebug() << "setup ui";
  // UI
  ui->setupUi(this);
  auto *contents = takeCentralWidget();
  const auto contentRect = ui->tabWidgetTCP->geometry();
  contents->setMinimumSize(contentRect.right() + 10, contentRect.bottom() + 10);
  auto *scroll = new QScrollArea(this);
  scroll->setWidget(contents);
  scroll->setWidgetResizable(true);
  setCentralWidget(scroll);
  for (auto *table : {ui->tableWidgetGenRules, ui->tableWidgetGroupRules,
                     ui->tableWidgetTCPDetAnom, ui->tableWidgetFlowDetAnom, ui->tableWidgetSOM})
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
  ui->tableWidgetGenRules->setColumnWidth(3, 115);
  ui->tableWidgetGenRules->setColumnWidth(5, 115);
  ui->tableWidgetGroupRules->setColumnWidth(3, 115);
  ui->tableWidgetGroupRules->setColumnWidth(5, 115);
  ui->tableWidgetTCPDetAnom->setColumnWidth(1, 140);
  ui->tableWidgetTCPDetAnom->setColumnWidth(3, 115);
  ui->tableWidgetTCPDetAnom->setColumnWidth(5, 115);
  ui->tableWidgetFlowDetAnom->setColumnWidth(1, 140);

  // som table
  const auto som = packs_receiver->flowModel();
  QTableWidget *som_table = ui->tableWidgetSOM;
  for (auto *header : {som_table->horizontalHeader(), som_table->verticalHeader()}) {
    header->setMinimumSectionSize(1);
    header->setSectionResizeMode(QHeaderView::Stretch);
  }
  int N = som->getN();
  int M = som->getM();
  int sz_one_n = (som_table->height() - 10) / N;
  // it should be trained until now

  for (int i = 0; i < N; i++) {
    som_table->insertRow(i);
    som_table->setRowHeight(i, sz_one_n);
  }

  som_table->setFont(QFont("Arial", 1));

  int sz_one_m = (som_table->width() - 10) / M;
  for (int i = 0; i < M; i++) {
    som_table->insertColumn(i);
    som_table->setColumnWidth(i, sz_one_m);
  }

  for (int i = 0; i < N; i++) {
    for (int j = 0; j < M; j++) {
      QTableWidgetItem *item = new QTableWidgetItem();
      som_table->setItem(i, j, item);
    }
  }

  refreshSomColors();

  // SEMAPHORES
  sem_dynamic_rules = new UnixSemaphore();

  auto *captureStatus = new QLabel(this);
  statusBar()->addPermanentWidget(captureStatus);
  connect(packs_receiver, &PacksReceiver::captureFailed, captureStatus, &QLabel::setText,
          Qt::QueuedConnection);
  connect(packs_receiver, &PacksReceiver::captureRecovered, captureStatus, &QLabel::clear,
          Qt::QueuedConnection);
  captureStatus->setText(packs_receiver->captureError());
  flowModelStatus = new QLabel(packs_receiver->flowModelError(), this);
  statusBar()->addPermanentWidget(flowModelStatus);
  if (!packs_receiver->tcpModelError().isEmpty())
    statusBar()->addPermanentWidget(
        new QLabel(tr("Unavailable TCP models: %1").arg(packs_receiver->tcpModelError()), this));
  auto *queueStatus = new QLabel(this);
  statusBar()->addPermanentWidget(queueStatus);
  auto *queueStatusTimer = new QTimer(this);
  connect(queueStatusTimer, &QTimer::timeout, this, [this, queueStatus] {
    const auto dropped = packs_receiver->droppedAnomalyCount();
    const auto lost = packs_receiver->droppedCaptureCount();
    if (dropped || lost)
      queueStatus->setText(tr("Capture packets lost: %1, anomaly results dropped: %2").arg(lost).arg(dropped));
  });
  queueStatusTimer->start(1000);
  run_pause = true;

  const auto &settings = detectionSettings.values();

  // FRAMES
  tcp_anomaly_frame = new AnomalyTcpFrame(ui->groupBoxTCPGraph, settings.tcpThreshold);
  tcp_anomaly_frame->setFixedWidth(ui->groupBoxTCPGraph->width() - 9);
  tcp_anomaly_frame->setFixedHeight(ui->groupBoxTCPGraph->height() - 25);
  tcp_anomaly_frame->move(5, 22);

  flow_anomaly_frame = new AnomalyTcpFrame(ui->groupBoxFlowGraph, settings.flowThreshold);
  flow_anomaly_frame->setFixedWidth(ui->groupBoxFlowGraph->width() - 9);
  flow_anomaly_frame->setFixedHeight(ui->groupBoxFlowGraph->height() - 25);
  flow_anomaly_frame->move(5, 22);

  // RULES
  const auto initialPolicy = policy.hasKernel() || QFileInfo::exists(AdsPaths::database())
                                 ? runResponsive([this] { return policy.synchronize(true); })
                                 : PolicyOperations::SavedPolicy{};
  user_rules = new QList<Rule *>();
  for (const auto &rule : initialPolicy.rules)
    user_rules->append(new Rule(rule));
  ads_rules = new QList<Rule *>();

  connect(ui->menu_2->actions()[0], SIGNAL(triggered()), this,
          SLOT(showSettings()));
  connect(ui->menu_3->actions()[0], SIGNAL(triggered()), this,
          SLOT(showRulesForm()));
  connect(ui->run_stop_action, &QAction::triggered, this, &MainWindow::run_pause_firewall);
  connect(ui->menu_4->actions()[0], SIGNAL(triggered()), this,
          SLOT(learnTcp()));
  connect(ui->menu_4->actions()[1], SIGNAL(triggered()), this,
          SLOT(learnFlow()));
  connect(ui->menu->actions()[0], SIGNAL(triggered()), this, SLOT(showAbout()));

  qDebug() << "main: nl maenagr";

  firewallStatus = new QLabel(this);
  statusBar()->addPermanentWidget(firewallStatus);
  if (policy.hasKernel()) {
    policyPending = initialPolicy.loaded && initialPolicy.status != PolicyOperations::Status::Applied;
    if (!initialPolicy.loaded)
      statusBar()->showMessage(tr("Could not load the saved firewall policy."));
    else if (policyPending)
      statusBar()->showMessage(tr("Saved firewall policy is awaiting synchronization."));

    if (const auto automatic = runResponsive([this] { return policy.readAutomatic(); })) {
      for (const auto &rule : *automatic)
        ads_rules->append(new Rule(rule));
    } else {
      statusBar()->showMessage(tr("Could not read rules from the kernel."));
    }
    auto inspection = runResponsive([this] { return policy.inspect(); });
    updateFirewallView(inspection.state, std::move(inspection.saved));
  }

  id_rule_dynamic = -1;
  for (const auto *rule : *ads_rules) {
    if (rule->id_rule > std::numeric_limits<int>::min())
      id_rule_dynamic = std::min(id_rule_dynamic, rule->id_rule - 1);
  }

  automaticRules.reset(new AutomaticRules(*ads_rules, mng, id_rule_dynamic));
  connect(automaticRules.get(), &AutomaticRules::error, this, [this](const QString &message) {
    statusBar()->showMessage(message);
  });
  connect(automaticRules.get(), &AutomaticRules::changed, this, &MainWindow::refreshVisibleRules);
  bindAutomaticRuleTable(*automaticRules, *ui->tableWidgetGenRules, AutomaticRules::Origin::Tcp);
  bindAutomaticRuleTable(*automaticRules, *ui->tableWidgetGroupRules, AutomaticRules::Origin::Flow);
  anomalyProcessing = std::make_unique<AnomalyProcessing>(receiver, automaticRules.get());

  qDebug() << "main: start readers";

  // READERS
  tcp_anomaly_reader = new AnomalyReaderTcp(
      this, ui->tableWidgetTCPDetAnom, *anomalyProcessing, tcp_anomaly_frame,
      {settings.tcpThreshold, settings.tcpRules, detectionSettings.guard()}, settings.tcpDropPorts);

  flow_anomaly_reader = new AnomalyReaderFlow(
      this, ui->tableWidgetSOM, ui->tableWidgetFlowDetAnom, *anomalyProcessing, flow_anomaly_frame,
      {settings.flowThreshold, settings.flowRules, detectionSettings.guard()});

  tcp_anomaly_reader->start();
  flow_anomaly_reader->start();
  if (policy.hasKernel()) {
    auto *retry = new QTimer(this);
    connect(retry, &QTimer::timeout, this, [this] {
      if (ruleOperation || (rulesForm && rulesForm->isOperationActive()) || QApplication::activeModalWidget())
        return;
      if (policyPending)
        synchronizePolicy(false);
      automaticRules->refresh();
      refreshFirewallStatus();
    });
    retry->start(3000);

    auto *refresh = new QTimer(this);
    connect(refresh, &QTimer::timeout, this, &MainWindow::refreshSavedPolicy);
    refresh->start(60000);
  }
}

MainWindow::~MainWindow() {
  tcp_anomaly_reader->stop();
  flow_anomaly_reader->stop();
  detectionSettings.wait();
  packs_receiver->stop();
  automaticRules->stop();

  policyRefresh.wait();
  firewallRefresh.wait();
  delete rulesForm.data();
  automaticRules->clearKernelRules();
  qDeleteAll(*user_rules);
  qDeleteAll(*ads_rules);
  delete user_rules;
  delete ads_rules;
  delete sem_dynamic_rules;
  delete ui;
}

void MainWindow::showRulesForm() {
  if (rulesForm) {
    rulesForm->raise();
    rulesForm->activateWindow();
    return;
  }
  auto *form = new RulesForm(this, user_rules, ads_rules, policy, sem_dynamic_rules);
  rulesForm = form;
  form->setPolicyRefreshActive(policyRefresh.running());
  connect(form, &RulesForm::policySyncPending, this, [this] { policyPending = true; });
  connect(automaticRules.get(), &AutomaticRules::changed, form, &RulesForm::reloadDynamicRules);
  connect(form, &RulesForm::dynamicRuleRemoved, automaticRules.get(), &AutomaticRules::forgetRemovedRule);
  form->setAttribute(Qt::WA_DeleteOnClose);
  form->setWindowFlags(((form->windowFlags() | Qt::Window | Qt::CustomizeWindowHint) &
                        ~Qt::WindowMaximizeButtonHint));
  form->setFixedSize(form->size());
  form->show();
  if (!policyRefresh.running())
    refreshVisibleRules();
}

void MainWindow::on_MainWindow_destroyed() {}

void MainWindow::refreshSavedPolicy() {
  synchronizePolicy(true);
}

void MainWindow::synchronizePolicy(bool refreshNames) {
  if (!policy.hasKernel() || ruleOperation || (rulesForm && rulesForm->isOperationActive()) ||
      QApplication::activeModalWidget())
    return;
  ruleOperation = true;
  if (rulesForm)
    rulesForm->setPolicyRefreshActive(true);
  policyRefresh.start(
      this, [operations = policy, refreshNames] { return operations.synchronize(refreshNames); },
      [this](const std::optional<PolicyOperations::SavedPolicy> &result) {
        if (rulesForm)
          rulesForm->setPolicyRefreshActive(false);
        if (!result || !result->loaded) {
          statusBar()->showMessage(tr("Could not refresh the saved firewall policy."));
        } else {
          qDeleteAll(*user_rules);
          user_rules->clear();
          for (const auto &rule : result->rules)
            user_rules->append(new Rule(rule));
          if (rulesForm)
            rulesForm->reloadUserRules();
          policyPending = result->status != PolicyOperations::Status::Applied;
          if (policyPending)
            statusBar()->showMessage(tr("Saved firewall policy is awaiting synchronization."));
        }
        refreshFirewallStatus();
        ruleOperation = false;
        emit savedPolicyRefreshed();
      });
}

void MainWindow::refreshFirewallStatus() {
  if (!policy.hasKernel() || firewallRefresh.running())
    return;
  const auto action = std::exchange(queuedFirewallAction, std::nullopt);
  firewallRefresh.start(
      this, [operations = policy, action] { return operations.inspect(action); },
      [this, action](std::optional<PolicyOperations::FirewallView> inspection) {
        if (queuedFirewallAction) {
          refreshFirewallStatus();
          return;
        }
        if (action) {
          ruleOperation = false;
          if (inspection && inspection->change == PolicyOperations::Status::Applied)
            statusBar()->clearMessage();
          else
            statusBar()->showMessage(tr("The kernel did not confirm the firewall state change."));
        }
        if (inspection)
          updateFirewallView(inspection->state, std::move(inspection->saved));
        else
          updateFirewallView(std::nullopt, std::nullopt);
      });
}

void MainWindow::updateFirewallView(std::optional<AdsFirewallState> state, std::optional<QList<Rule>> saved) {
  firewallSnapshot = state;
  installedSavedRules = std::move(saved);
  if (!state) {
    firewallStatus->setText(tr("Firewall state unavailable"));
    ui->run_stop_action->setEnabled(false);
    refreshVisibleRules();
    return;
  }
  const auto &status = *state;
  run_pause = status.enabled;
  ui->run_stop_action->setText(run_pause ? tr("Pause") : tr("Continue"));
  ui->run_stop_action->setEnabled(status.configured && status.hooks_active);
  if (!status.configured)
    firewallStatus->setText(tr("Filtering disabled in module configuration"));
  else if (!status.hooks_active)
    firewallStatus->setText(tr("Firewall hooks inactive"));
  else if (!run_pause)
    firewallStatus->setText(tr("Filtering paused"));
  else if (!status.policy_ready)
    firewallStatus->setText(tr("Waiting for saved policy"));
  else
    firewallStatus->setText(tr("Filtering enabled"));
  refreshVisibleRules();
}

void MainWindow::refreshVisibleRules() {
  if (!rulesForm && ui->tableWidgetGenRules->rowCount() == 0 && ui->tableWidgetGroupRules->rowCount() == 0)
    return;
  const auto state = installedSavedRules ? firewallSnapshot : std::nullopt;
  QList<Rule> installed;
  if (state) {
    installed = *installedSavedRules;
    for (const auto *rule : *ads_rules)
      installed.append(*rule);
  }
  if (rulesForm)
    rulesForm->setFirewallView(installed, state);
  for (auto *table : {ui->tableWidgetGenRules, ui->tableWidgetGroupRules}) {
    for (int row = 0; row < table->rowCount(); ++row) {
      const int id = table->item(row, 0)->data(Qt::UserRole).toInt();
      const auto found = std::find_if(ads_rules->cbegin(), ads_rules->cend(),
                                     [&](const Rule *rule) { return rule->id_rule == id; });
      if (found != ads_rules->cend()) {
        const auto status = RulesForm::ruleStatus(**found, installed, state);
        for (int column = 0; column < table->columnCount(); ++column)
          table->item(row, column)->setToolTip(status);
      }
    }
  }
}

void MainWindow::refreshSomColors() {
  if (flowModelStatus)
    flowModelStatus->setText(packs_receiver->flowModelError());
  const auto som = packs_receiver->flowModel();
  auto *som_table = ui->tableWidgetSOM;
  const int N = som->getN(), M = som->getM();
  QColor color;
  for (int i = 0; i < N; i++) {
    for (int j = 0; j < M; j++) {
      color.setRgbF(1.0, 0, 0, som->getNeuron(i, j)->getAnomaly() / 100);
      som_table->item(i, j)->setBackground(color);
    }
  }

}

void MainWindow::learnTcp() {
  TcpTraining training(*packs_receiver);
  LearningTcpDialog dialog(this, training);
  auto *form = &dialog;
  form->setWindowFlags(((form->windowFlags() | Qt::CustomizeWindowHint) &
                        ~Qt::WindowMaximizeButtonHint &
                        ~Qt::WindowCloseButtonHint));
  form->setFixedSize(form->size());
  form->exec();
}

void MainWindow::learnFlow() {
  if (detectionSettings.applying())
    return;
  FlowTraining training(*packs_receiver);
  LearningFlowDialog dialog(this, training);
  auto *form = &dialog;
  form->setWindowFlags(((form->windowFlags() | Qt::CustomizeWindowHint) &
                        ~Qt::WindowMaximizeButtonHint &
                        ~Qt::WindowCloseButtonHint));
  form->setFixedSize(form->size());
  form->exec();
}

void MainWindow::showSettings() {
  if (detectionSettings.applying())
    return;
  auto requested = detectionSettings.values();
  AdsSettingsDialog dialog(this, &detectionSettings.guard(), &requested.tcpDepth, &requested.tcpThreshold,
                           &requested.tcpRules, &requested.tcpDropPorts, &requested.flowThreshold,
                           &requested.flowRules, &requested.flowWindow, &requested.training);
  dialog.setWindowFlags((dialog.windowFlags() | Qt::CustomizeWindowHint) & ~Qt::WindowMaximizeButtonHint);
  dialog.setFixedSize(dialog.size());
  if (!dialog.exec())
    return;

  const auto error = detectionSettings.apply(requested, [this](bool applied) {
    ui->actionSettings->setEnabled(true);
    ui->actionFlow->setEnabled(true);
    if (applied) {
      const auto &settings = detectionSettings.values();
      tcp_anomaly_frame->setLimit(settings.tcpThreshold);
      flow_anomaly_frame->setLimit(settings.flowThreshold);
      refreshSomColors();
      statusBar()->clearMessage();
    } else {
      statusBar()->showMessage(tr("Could not apply the saved ADS settings."));
    }
    emit settingsApplied();
  });
  if (error) {
    statusBar()->showMessage(tr("Could not save ADS settings: %1").arg(*error));
    return;
  }
  ui->actionSettings->setEnabled(false);
  ui->actionFlow->setEnabled(false);
  statusBar()->showMessage(tr("Applying ADS settings."));
}

void MainWindow::run_pause_firewall() {
  if (!policy.hasKernel() || ruleOperation)
    return;
  ruleOperation = true;
  queuedFirewallAction = !run_pause;
  ui->run_stop_action->setEnabled(false);
  refreshFirewallStatus();
}

void MainWindow::showAbout() {
  QMessageBox msgBox;
  msgBox.setText(
      "ADS for network traffic\nDevelopers: \n"
      "Chudov Roman (ui, detectors, thesis)\nStaroletov Sergey (system "
      "part, ideas, fixes)\n2013, 2015, 2021\nBarnaul");
  msgBox.exec();
}

void MainWindow::on_pushButtonFalseAlarm_clicked() { correctAlert(*ui->tableWidgetTCPDetAnom, false); }

void MainWindow::on_pushButtonFalseAlarmFlow_clicked() { correctAlert(*ui->tableWidgetFlowDetAnom, true); }

void MainWindow::correctAlert(QTableWidget &table, bool flow) {
  if (anomalyProcessing->correctionPending() || (flow && detectionSettings.applying()) ||
      table.currentRow() < 0)
    return;
  const auto id = alertIdAt(table, table.currentRow());
  if (flow)
    flow_anomaly_reader->stop();
  else
    tcp_anomaly_reader->stop();

  anomalyProcessing->correct(
      id,
      [this, &table, id, flow](const AnomalyProcessing::CorrectionResult &result) {
        if (flow)
          flow_anomaly_reader->start();
        else
          tcp_anomaly_reader->start();
        using Status = AnomalyProcessing::CorrectionStatus;
        switch (result.status) {
        case Status::Corrected:
          removeAlertRow(table, id);
          statusBar()->clearMessage();
          break;
        case Status::PreviousFlowModel:
          removeAlertRow(table, id);
          statusBar()->showMessage(
              tr("This alert belongs to a previous flow model. Its automatic rule was withdrawn."));
          break;
        case Status::SaveFailed:
          statusBar()->showMessage(
              result.error.isEmpty() ? tr("Could not save the TCP false alarm correction.") : result.error);
          break;
        case Status::RuleRemovalPending:
          statusBar()->showMessage(tr("Removal of the automatic rule can be retried."));
          break;
        case Status::Unavailable:
          statusBar()->showMessage(tr("The evidence for this alert is unavailable."));
          break;
        case Status::Busy:
          break;
        }
      },
      [this] { refreshSomColors(); });
}

void MainWindow::on_tableWidgetSOM_cellClicked(int row, int column) {
  QMessageBox msgBox;

  QString txt;

  const auto som = packs_receiver->flowModel();
  const auto *n = som->getNeuron(row, column);
  if (!n)
    return;

  txt = "Anomaly : " + QString::number(n->getAnomaly()) + "\n\n";
  txt += "Vector blurred: \n";
  int max = n->getDimension();
  for (int i = 0; i < max; i++) {
    double k = n->getKoeff(i);
    if (k < 10e-3)
      k = 0;
    txt += QString::number(k, 'g', 3) + "\n";
  }

  msgBox.setText(txt);
  msgBox.exec();
}
