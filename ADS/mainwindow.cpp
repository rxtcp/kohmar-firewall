/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "mainwindow.h"
#include "ads_settings_dialog.h"
#include "alert_table.h"
#include "anomaly_reader_flow.h"
#include "anomaly_reader_tcp.h"
#include "automatic_rule_table.h"
#include "learning_flow_dialog.h"
#include "learning_tcp_dialog.h"
#include "rulesform.h"
#include "rule_table.h"
#include "ui_mainwindow.h"

#include <QApplication>
#include <QDockWidget>
#include <QScrollArea>
#include <QHeaderView>
#include <QMessageBox>
#include <QPushButton>
#include <QStatusBar>
#include <QTimer>
#include <QVBoxLayout>
#include <algorithm>

MainWindow::MainWindow(QWidget *parent, AdsApplication &application)
    : QMainWindow(parent), ui(new Ui::MainWindow), application(application) {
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

  auto *somTable = ui->tableWidgetSOM;
  for (auto *header : {somTable->horizontalHeader(), somTable->verticalHeader()}) {
    header->setMinimumSectionSize(1);
    header->setSectionResizeMode(QHeaderView::Stretch);
  }
  somTable->setFont(QFont("Arial", 1));
  refreshSomColors();

  auto *captureStatus = new QLabel(this);
  statusBar()->addPermanentWidget(captureStatus);
  connect(&application, &AdsApplication::captureFailed, captureStatus, &QLabel::setText,
          Qt::QueuedConnection);
  connect(&application, &AdsApplication::captureRecovered, captureStatus, &QLabel::clear,
          Qt::QueuedConnection);
  captureStatus->setText(application.captureError());
  flowModelStatus = new QLabel(application.flowModelError(), this);
  statusBar()->addPermanentWidget(flowModelStatus);
  if (!application.tcpModelError().isEmpty())
    statusBar()->addPermanentWidget(
        new QLabel(tr("Unavailable TCP models: %1").arg(application.tcpModelError()), this));
  auto *queueStatus = new QLabel(this);
  statusBar()->addPermanentWidget(queueStatus);
  auto *queueStatusTimer = new QTimer(this);
  connect(queueStatusTimer, &QTimer::timeout, this, [this, queueStatus] {
    const auto dropped = this->application.droppedAnomalyCount();
    const auto lost = this->application.droppedCaptureCount();
    if (dropped || lost)
      queueStatus->setText(tr("Capture packets lost: %1, anomaly results dropped: %2").arg(lost).arg(dropped));
  });
  queueStatusTimer->start(1000);
  run_pause = true;

  const auto &settings = application.settings().values();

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
  const auto initial = application.initializePolicy();
  user_rules = new QList<Rule *>();
  for (const auto &rule : initial.saved.rules)
    user_rules->append(new Rule(presentRule(rule)));
  for (const auto &selector : initial.saved.inactive)
    user_rules->append(new Rule(presentRule(selector)));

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
  if (initial.firewall) {
    if (!initial.saved.loaded())
      statusBar()->showMessage(tr("Could not load the saved firewall policy."));
    else if (initial.saved.status != PolicyOperations::Status::Applied)
      statusBar()->showMessage(tr("Saved firewall policy is awaiting synchronization."));
    if (!initial.automaticLoaded)
      statusBar()->showMessage(tr("Could not read rules from the kernel."));
    updateFirewallView(initial.firewall->state, initial.firewall->saved);
  }

  auto &automaticRules = application.automaticPolicy();
  connect(&automaticRules, &AutomaticRules::error, this,
          [this](const QString &message) { statusBar()->showMessage(message); });
  connect(&automaticRules, &AutomaticRules::changed, this, &MainWindow::refreshVisibleRules);
  bindAutomaticRuleTable(automaticRules, *ui->tableWidgetGenRules, AutomaticRules::Origin::Tcp);
  bindAutomaticRuleTable(automaticRules, *ui->tableWidgetGroupRules, AutomaticRules::Origin::Flow);

  auto *tcp = new AnomalyReaderTcp(this, ui->tableWidgetTCPDetAnom, tcp_anomaly_frame);
  auto *flow =
      new AnomalyReaderFlow(this, ui->tableWidgetSOM, ui->tableWidgetFlowDetAnom, flow_anomaly_frame);
  connect(&application, &AdsApplication::tcpScore, tcp, &AnomalyReaderTcp::showScore);
  connect(&application, &AdsApplication::tcpAlert, tcp, &AnomalyReaderTcp::showAlert);
  connect(&application, &AdsApplication::flowScore, flow, &AnomalyReaderFlow::showScore);
  connect(&application, &AdsApplication::flowAlert, flow, &AnomalyReaderFlow::showAlert);
  connect(&application, &AdsApplication::detectorAlert, this, &MainWindow::showRegisteredAlert);
  connect(&application, &AdsApplication::policyRefreshActivity, this, [this](bool active) {
    if (rulesForm)
      rulesForm->setPolicyRefreshActive(active);
  });
  connect(&application, &AdsApplication::savedPolicyUpdated, this, &MainWindow::updateSavedPolicy);
  connect(&application, &AdsApplication::firewallUpdated, this, &MainWindow::updateFirewall);
  application.setPolicyRefreshGuard([self = QPointer<MainWindow>(this)] {
    return self && !(self->rulesForm && self->rulesForm->isOperationActive()) &&
           !QApplication::activeModalWidget();
  });
}

MainWindow::~MainWindow() {
  delete rulesForm.data();
  qDeleteAll(*user_rules);
  delete user_rules;
  delete ui;
}

void MainWindow::showRulesForm() {
  if (rulesForm) {
    rulesForm->raise();
    rulesForm->activateWindow();
    return;
  }
  auto *form =
      new RulesForm(this, user_rules, application.policyOperations(), &application.automaticPolicy());
  rulesForm = form;
  form->setPolicyRefreshActive(application.policyRefreshActive());
  connect(form, &RulesForm::policySyncPending, &application, &AdsApplication::markPolicyPending);
  form->setAttribute(Qt::WA_DeleteOnClose);
  form->setWindowFlags(((form->windowFlags() | Qt::Window | Qt::CustomizeWindowHint) &
                        ~Qt::WindowMaximizeButtonHint));
  form->setFixedSize(form->size());
  form->show();
  if (!application.policyRefreshActive())
    refreshVisibleRules();
}

void MainWindow::updateSavedPolicy(const std::optional<PolicyOperations::SavedPolicy> &result) {
  if (!result || !result->loaded()) {
    statusBar()->showMessage(tr("Could not refresh the saved firewall policy."));
    return;
  }
  qDeleteAll(*user_rules);
  user_rules->clear();
  for (const auto &rule : result->rules)
    user_rules->append(new Rule(presentRule(rule)));
  for (const auto &selector : result->inactive)
    user_rules->append(new Rule(presentRule(selector)));
  if (rulesForm)
    rulesForm->reloadUserRules();
  if (result->status != PolicyOperations::Status::Applied)
    statusBar()->showMessage(tr("Saved firewall policy is awaiting synchronization."));
}

void MainWindow::updateFirewall(const std::optional<PolicyOperations::FirewallView> &inspection,
                                bool changed) {
  if (changed) {
    if (inspection && inspection->change == PolicyOperations::Status::Applied)
      statusBar()->clearMessage();
    else
      statusBar()->showMessage(tr("The kernel did not confirm the firewall state change."));
  }
  if (inspection)
    updateFirewallView(inspection->state, inspection->saved);
  else
    updateFirewallView(std::nullopt, std::nullopt);
}

void MainWindow::updateFirewallView(std::optional<policy::FilterState> state,
                                    const std::optional<policy::AppliedPolicy> &saved) {
  firewallSnapshot = state;
  installedSavedRules.reset();
  if (saved) {
    auto &rules = installedSavedRules.emplace();
    for (const auto &rule : *saved)
      rules.append(presentAppliedRule(rule));
  }
  if (!state) {
    firewallStatus->setText(tr("Firewall state unavailable"));
    ui->run_stop_action->setEnabled(false);
    refreshVisibleRules();
    return;
  }
  const auto &status = *state;
  run_pause = status.enabled;
  ui->run_stop_action->setText(run_pause ? tr("Pause") : tr("Continue"));
  ui->run_stop_action->setEnabled(status.configured && status.hooksActive);
  if (!status.configured)
    firewallStatus->setText(tr("Filtering disabled in module configuration"));
  else if (!status.hooksActive)
    firewallStatus->setText(tr("Firewall hooks inactive"));
  else if (!run_pause)
    firewallStatus->setText(tr("Filtering paused"));
  else if (!status.policyReady)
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
  const auto automatic = application.automaticPolicy().installedRules();
  if (state) {
    installed = *installedSavedRules;
    for (const auto &rule : automatic)
      installed.append(presentAppliedRule(rule));
  }
  if (rulesForm)
    rulesForm->setFirewallView(installed, state);
  for (auto *table : {ui->tableWidgetGenRules, ui->tableWidgetGroupRules}) {
    for (int row = 0; row < table->rowCount(); ++row) {
      const int id = table->item(row, 0)->data(Qt::UserRole).toInt();
      const auto found = std::find_if(automatic.cbegin(), automatic.cend(),
                                      [&](const policy::AppliedRule &rule) { return rule.id.value == id; });
      if (found != automatic.cend()) {
        const auto status = rule_table::status(presentAppliedRule(*found), installed, state);
        for (int column = 0; column < table->columnCount(); ++column)
          table->item(row, column)->setToolTip(status);
      }
    }
  }
}

void MainWindow::refreshSomColors() {
  if (flowModelStatus)
    flowModelStatus->setText(application.flowModelError());
  renderSomMap(*ui->tableWidgetSOM, application.somMap());
}

void MainWindow::learnTcp() {
  auto training = application.tcpTraining();
  LearningTcpDialog dialog(this, training);
  auto *form = &dialog;
  form->setWindowFlags(((form->windowFlags() | Qt::CustomizeWindowHint) &
                        ~Qt::WindowMaximizeButtonHint &
                        ~Qt::WindowCloseButtonHint));
  form->setFixedSize(form->size());
  form->exec();
}

void MainWindow::learnFlow() {
  if (application.settings().applying())
    return;
  auto training = application.flowTraining();
  LearningFlowDialog dialog(this, training);
  auto *form = &dialog;
  form->setWindowFlags(((form->windowFlags() | Qt::CustomizeWindowHint) &
                        ~Qt::WindowMaximizeButtonHint &
                        ~Qt::WindowCloseButtonHint));
  form->setFixedSize(form->size());
  form->exec();
}

void MainWindow::showSettings() {
  if (application.settings().applying())
    return;
  auto requested = application.settings().values();
  AdsSettingsDialog dialog(this, requested, application.settings().maximumFlowWindow());
  dialog.setWindowFlags((dialog.windowFlags() | Qt::CustomizeWindowHint) & ~Qt::WindowMaximizeButtonHint);
  dialog.setFixedSize(dialog.size());
  if (!dialog.exec())
    return;

  const auto error =
      application.settings().apply(requested, [this, self = QPointer<MainWindow>(this)](bool applied) {
        if (!self)
          return;
        ui->actionSettings->setEnabled(true);
        ui->actionFlow->setEnabled(true);
        if (applied) {
          const auto &settings = application.settings().values();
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
  if (application.setFiltering(!run_pause))
    ui->run_stop_action->setEnabled(false);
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

void MainWindow::showRegisteredAlert(const AnomalyProcessing::DetectorAlert &update) {
  const auto &alert = update.alert;
  if (!std::holds_alternative<std::monostate>(alert.result.detail))
    return;
  if (!registeredAlerts) {
    auto *dock = new QDockWidget(tr("Registered detector alerts"), this);
    auto *content = new QWidget(dock);
    auto *layout = new QVBoxLayout(content);
    registeredAlerts = new QTableWidget(0, 3, content);
    registeredAlerts->setObjectName("registeredDetectorAlerts");
    registeredAlerts->setHorizontalHeaderLabels({tr("Detector"), tr("Score"), tr("Time")});
    registeredAlerts->setSelectionBehavior(QAbstractItemView::SelectRows);
    registeredAlerts->setSelectionMode(QAbstractItemView::SingleSelection);
    registeredAlerts->setEditTriggers(QAbstractItemView::NoEditTriggers);
    registeredAlerts->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
    auto *correct = new QPushButton(tr("False alarm"), content);
    correct->setObjectName("correctRegisteredAlert");
    correct->setEnabled(false);
    connect(registeredAlerts, &QTableWidget::currentCellChanged, correct, [this, correct](int row) {
      const auto *selected = registeredAlerts->item(row, 0);
      correct->setEnabled(selected && selected->data(Qt::UserRole + 1).toBool());
    });
    connect(correct, &QPushButton::clicked, this, [this] { correctAlert(*registeredAlerts, false); });
    layout->addWidget(registeredAlerts);
    layout->addWidget(correct);
    dock->setWidget(content);
    addDockWidget(Qt::BottomDockWidgetArea, dock);
  }
  if (update.history.evicted)
    removeAlertRow(*registeredAlerts, *update.history.evicted);
  const int row = registeredAlerts->rowCount();
  registeredAlerts->insertRow(row);
  auto *detector = new QTableWidgetItem(QString::number(quint32(alert.result.detector)));
  detector->setData(Qt::UserRole, QVariant::fromValue(alert.id));
  detector->setData(Qt::UserRole + 1, alert.canCorrect());
  registeredAlerts->setItem(row, 0, detector);
  registeredAlerts->setItem(row, 1, new QTableWidgetItem(QString::number(alert.result.output.score)));
  registeredAlerts->setItem(row, 2, new QTableWidgetItem(alert.time.toString("hh:mm:ss")));
}

void MainWindow::correctAlert(QTableWidget &table, bool flow) {
  if (application.correctionPending() || (flow && application.settings().applying()) ||
      table.currentRow() < 0)
    return;
  const auto id = alertIdAt(table, table.currentRow());
  const QPointer<MainWindow> self(this);
  application.correct(
      id,
      [this, self, &table, id](const AlertCorrectionResult &result) {
        if (!self)
          return;
        using Status = AlertCorrectionStatus;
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
      [self] {
        if (self)
          self->refreshSomColors();
      });
}

void MainWindow::on_tableWidgetSOM_cellClicked(int row, int column) {
  const auto cell = application.somCell(row, column);
  if (!cell)
    return;

  QMessageBox dialog;
  dialog.setText(somCellText(*cell));
  dialog.exec();
}
