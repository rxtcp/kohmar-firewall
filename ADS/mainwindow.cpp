/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "mainwindow.h"
#include "../Common/ads_paths.h"
#include "background_task.h"
#include "ui_mainwindow.h"

#include <QFileInfo>
#include <QApplication>
#include <QSaveFile>
#include <QScrollArea>
#include <QHeaderView>
#include <QLockFile>
#include <QStatusBar>
#include <algorithm>
#include <limits>

namespace {
bool saveSettings(const QString &path, const QList<QPair<QByteArray, QByteArray>> &values, QString &error) {
  QLockFile lock(path + ".lock");
  if (!lock.tryLock(0)) {
    error = QObject::tr("The settings file is in use.");
    return false;
  }
  QFile input(path);
  QList<QByteArray> lines;
  if (input.exists()) {
    if (input.open(QIODevice::ReadOnly)) {
      while (!input.atEnd()) {
        auto line = input.readLine();
        if (line.isEmpty())
          break;
        lines.append(std::move(line));
      }
    }
    if (input.error() != QFileDevice::NoError) {
      error = input.errorString();
      return false;
    }
  }

  QSet<QByteArray> found;
  int firstSection = lines.size();
  bool global = true;
  for (int i = 0; i < lines.size(); ++i) {
    auto &line = lines[i];
    const auto trimmed = line.trimmed();
    if (trimmed.startsWith('[')) {
      firstSection = std::min(firstSection, i);
      global = trimmed == "[General]";
    }
    const auto separator = line.indexOf('=');
    if (!global || separator <= 0)
      continue;
    const auto key = line.left(separator).trimmed();
    const auto setting = std::find_if(values.cbegin(), values.cend(), [&](const auto &value) {
      return value.first == key;
    });
    if (setting == values.cend())
      continue;
    auto comment = line.indexOf(';', separator + 1);
    if (comment < 0)
      comment = line.indexOf('#', separator + 1);
    const QByteArray newline = line.endsWith("\r\n") ? QByteArray("\r\n") : QByteArray("\n");
    line = line.left(separator + 1) + setting->second +
           (comment < 0 ? newline : QByteArray(" ") + line.mid(comment));
    if (!line.endsWith('\n'))
      line += newline;
    found.insert(key);
  }
  for (const auto &value : values) {
    if (!found.contains(value.first)) {
      if (firstSection > 0 && !lines.at(firstSection - 1).endsWith('\n'))
        lines[firstSection - 1] += '\n';
      lines.insert(firstSection++, value.first + '=' + value.second + '\n');
    }
  }
  QSaveFile output(path);
  if (output.open(QIODevice::WriteOnly)) {
    for (const auto &line : lines) {
      if (output.write(line) != line.size()) {
        error = output.errorString();
        return false;
      }
    }
    if (output.commit())
      return true;
  }
  error = output.errorString();
  return false;
}

struct FirewallInspection {
  bool confirmed = false;
  std::optional<AdsFirewallState> state;
  std::optional<QList<Rule>> saved;
};

FirewallInspection inspectFirewall(NetLinkManager &kernel, std::optional<int> action = std::nullopt) {
  FirewallInspection result;
  Command command{};
  command.action = action.value_or(0);
  result.confirmed = !action || kernel.sendCommand(command);
  AdsFirewallState status{};
  if (!kernel.getFirewallState(status))
    return result;
  result.state = status;
  QList<Rule *> manual;
  if (kernel.getSavedRulesFromKernel(&manual)) {
    result.saved.emplace();
    for (const auto *rule : manual)
      result.saved->append(*rule);
  }
  qDeleteAll(manual);
  return result;
}
}

MainWindow::MainWindow(QWidget *parent, NetLinkManager *mng,
                       PacksReceiver &receiver)
    : QMainWindow(parent), ui(new Ui::MainWindow), packs_receiver(&receiver) {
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
  ui->tableWidgetTCPDetAnom->setColumnHidden(6, true);
  ui->tableWidgetTCPDetAnom->setColumnHidden(7, true);
  ui->tableWidgetFlowDetAnom->setColumnWidth(1, 140);
  ui->tableWidgetFlowDetAnom->setColumnHidden(2, true);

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
  sem_settings_tcp = new UnixSemaphore();

  nlManager = mng;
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

  isLearnTcp = packs_receiver->getIsLearnTcp();
  tcp_depth = packs_receiver->getTcpDepth();
  tcp_anomaly_limit = packs_receiver->getTcpAnomalyLimit();
  tcp_gen_rules = packs_receiver->getTcpGenerateRules();
  tcp_drop_ports = packs_receiver->getTcpDropPorts();

  flow_packs_max_count = packs_receiver->getFlowPacksMaxCount();
  flow_min_count_packs_in_conn = packs_receiver->getFlowMinCountPacksInConn();
  flow_anomaly_limit = packs_receiver->getFlowAnomalyLimit();
  flow_gen_rules = packs_receiver->getFlowGenerateRules();

  // FRAMES
  tcp_anomaly_frame =
      new AnomalyTcpFrame(ui->groupBoxTCPGraph, tcp_anomaly_limit);
  tcp_anomaly_frame->setFixedWidth(ui->groupBoxTCPGraph->width() - 9);
  tcp_anomaly_frame->setFixedHeight(ui->groupBoxTCPGraph->height() - 25);
  tcp_anomaly_frame->move(5, 22);

  flow_anomaly_frame =
      new AnomalyTcpFrame(ui->groupBoxFlowGraph, flow_anomaly_limit);
  flow_anomaly_frame->setFixedWidth(ui->groupBoxFlowGraph->width() - 9);
  flow_anomaly_frame->setFixedHeight(ui->groupBoxFlowGraph->height() - 25);
  flow_anomaly_frame->move(5, 22);

  // RULES
  const auto policy = nlManager || QFileInfo::exists(AdsPaths::database())
      ? runResponsive([&] { return DbManager::synchronizePolicy(nlManager, true); })
      : DbManager::PolicySnapshot{};
  user_rules = new QList<Rule *>();
  for (const auto &rule : policy.rules)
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
  if (nlManager) {
    policyPending = policy.loaded && !policy.applied;
    if (!policy.loaded)
      statusBar()->showMessage(tr("Could not load the saved firewall policy."));
    else if (policyPending)
      statusBar()->showMessage(tr("Saved firewall policy is awaiting synchronization."));

    if (!runResponsive([&] { return nlManager->getDynamicRulesFromKernel(ads_rules); }))
      statusBar()->showMessage(tr("Could not read rules from the kernel."));
    auto inspection = runResponsive([&] { return inspectFirewall(*nlManager); });
    updateFirewallView(inspection.state, std::move(inspection.saved));
  }

  id_rule_dynamic = -1;
  for (const auto *rule : *ads_rules) {
    if (rule->id_rule > std::numeric_limits<int>::min())
      id_rule_dynamic = std::min(id_rule_dynamic, rule->id_rule - 1);
  }

  automaticRules.reset(new AutomaticRules(*ads_rules, nlManager, id_rule_dynamic));
  connect(automaticRules.get(), &AutomaticRules::error, this, [this](const QString &message) {
    statusBar()->showMessage(message);
  });
  connect(automaticRules.get(), &AutomaticRules::changed, this, &MainWindow::refreshVisibleRules);

  qDebug() << "main: start readers";

  // READERS
  tcp_anomaly_reader = new AnomalyReaderTcp(
      this, ui->tableWidgetTCPDetAnom, ui->tableWidgetGenRules, packs_receiver,
      tcp_anomaly_frame, automaticRules.get(), &tcp_anomaly_limit,
      &tcp_gen_rules, sem_settings_tcp, &tcp_drop_ports);

  flow_anomaly_reader = new AnomalyReaderFlow(
      this, ui->tableWidgetSOM, ui->tableWidgetFlowDetAnom,
      ui->tableWidgetGroupRules, packs_receiver, flow_anomaly_frame, automaticRules.get(),
      &flow_anomaly_limit, &flow_gen_rules, sem_settings_tcp);

  tcp_anomaly_reader->start();
  flow_anomaly_reader->start();
  if (nlManager) {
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
  settingsTask.wait();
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
  delete sem_settings_tcp;
  delete ui;
}

void MainWindow::showRulesForm() {
  if (rulesForm) {
    rulesForm->raise();
    rulesForm->activateWindow();
    return;
  }
  auto *form = new RulesForm(this, user_rules, ads_rules, nlManager, sem_dynamic_rules);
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
  if (!nlManager || ruleOperation || (rulesForm && rulesForm->isOperationActive()) ||
      QApplication::activeModalWidget())
    return;
  ruleOperation = true;
  if (rulesForm)
    rulesForm->setPolicyRefreshActive(true);
  policyRefresh.start(this, [kernel = nlManager, refreshNames] {
    return DbManager::synchronizePolicy(kernel, refreshNames);
  }, [this](const std::optional<DbManager::PolicySnapshot> &result) {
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
      policyPending = !result->applied;
      if (policyPending)
        statusBar()->showMessage(tr("Saved firewall policy is awaiting synchronization."));
    }
    refreshFirewallStatus();
    ruleOperation = false;
    emit savedPolicyRefreshed();
  });
}

void MainWindow::refreshFirewallStatus() {
  if (!nlManager || firewallRefresh.running())
    return;
  const auto action = std::exchange(queuedFirewallAction, std::nullopt);
  firewallRefresh.start(this, [kernel = nlManager, action] {
    return inspectFirewall(*kernel, action);
  }, [this, action](std::optional<FirewallInspection> inspection) {
    if (queuedFirewallAction) {
      refreshFirewallStatus();
      return;
    }
    if (action) {
      ruleOperation = false;
      if (inspection && inspection->confirmed)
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
  LearningTcpDialog dialog(this, *packs_receiver);
  auto *form = &dialog;
  form->setWindowFlags(((form->windowFlags() | Qt::CustomizeWindowHint) &
                        ~Qt::WindowMaximizeButtonHint &
                        ~Qt::WindowCloseButtonHint));
  form->setFixedSize(form->size());
  form->exec();
}

void MainWindow::learnFlow() {
  if (settingsTask.running())
    return;
  LearningFlowDialog dialog(this, *packs_receiver);
  auto *form = &dialog;
  form->setWindowFlags(((form->windowFlags() | Qt::CustomizeWindowHint) &
                        ~Qt::WindowMaximizeButtonHint &
                        ~Qt::WindowCloseButtonHint));
  form->setFixedSize(form->size());
  form->exec();
}

void MainWindow::showSettings() {
  if (settingsTask.running())
    return;
  TrainingParameters parameters = packs_receiver->trainingParameters();
  int depth = tcp_depth, tcpLimit = tcp_anomaly_limit, ports = tcp_drop_ports;
  int flowLimit = flow_anomaly_limit, window = flow_packs_max_count;
  bool tcpRules = tcp_gen_rules, flowRules = flow_gen_rules;
  AdsSettingsDialog dialog(this, sem_settings_tcp, &depth, &tcpLimit, &tcpRules,
                           &ports, &flowLimit, &flowRules, &window, &parameters);
  dialog.setWindowFlags((dialog.windowFlags() | Qt::CustomizeWindowHint) & ~Qt::WindowMaximizeButtonHint);
  dialog.setFixedSize(dialog.size());
  if (!dialog.exec())
    return;

  QString error;
  const QList<QPair<QByteArray, QByteArray>> values{
      {"tcp_anomaly_depth", QByteArray::number(depth)},
      {"tcp_anomaly_limit", QByteArray::number(tcpLimit)},
      {"tcp_generate_rules", tcpRules ? "true" : "false"},
      {"tcp_drop_ports", QByteArray::number(ports)},
      {"flow_packs_max_count", QByteArray::number(window)},
      {"flow_min_count_packs_in_conn", QByteArray::number(flow_min_count_packs_in_conn)},
      {"flow_anomaly_limit", QByteArray::number(flowLimit)},
      {"flow_generate_rules", flowRules ? "true" : "false"},
      {"tcp_feedback", QByteArray::number(parameters.tcpFeedback)},
      {"som_iterations", QByteArray::number(parameters.somIterations)},
      {"som_rate", QByteArray::number(parameters.somRate)},
      {"som_radius", QByteArray::number(parameters.somRadius)},
  };
  if (!saveSettings(AdsPaths::file("ads.settings"), values, error)) {
    statusBar()->showMessage(tr("Could not save ADS settings: %1").arg(error));
    return;
  }

  ui->actionSettings->setEnabled(false);
  ui->actionFlow->setEnabled(false);
  statusBar()->showMessage(tr("Applying ADS settings."));
  settingsTask.start(this, [receiver = packs_receiver, depth, window, parameters] {
    receiver->applySettings(depth, window, parameters);
    return true;
  }, [this, depth, tcpLimit, ports, flowLimit, window, tcpRules, flowRules](std::optional<bool> applied) {
    ui->actionSettings->setEnabled(true);
    ui->actionFlow->setEnabled(true);
    if (applied.value_or(false)) {
      tcp_depth = depth;
      tcp_anomaly_limit = tcpLimit;
      tcp_gen_rules = tcpRules;
      tcp_drop_ports = ports;
      flow_packs_max_count = window;
      flow_anomaly_limit = flowLimit;
      flow_gen_rules = flowRules;
      tcp_anomaly_frame->setLimit(tcpLimit);
      flow_anomaly_frame->setLimit(flowLimit);
      refreshSomColors();
      statusBar()->clearMessage();
    } else {
      statusBar()->showMessage(tr("Could not apply the saved ADS settings."));
    }
    emit settingsApplied();
  });
}

void MainWindow::run_pause_firewall() {
  if (!nlManager || ruleOperation)
    return;
  ruleOperation = true;
  queuedFirewallAction = run_pause ? PAUSE_COMMAND : START_COMMAND;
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

void MainWindow::on_pushButtonFalseAlarm_clicked() {
  if (feedbackInProgress)
    return;
  auto *table = ui->tableWidgetTCPDetAnom;
  const int row = table->currentRow();
  if (row < 0)
    return;
  auto *alert = table->item(row, 0);
  constexpr int persisted = Qt::UserRole + 2;
  tcp_anomaly_reader->stop();
  if (!alert->data(persisted).toBool()) {
    const auto *evidence = table->item(row, 6);
    const auto states = evidence->text().toLatin1();
    const auto context = evidence->data(Qt::UserRole).toByteArray();
    const int predictor = table->item(row, 7)->text().toInt();
    feedbackInProgress = true;
    const bool saved = runResponsive([receiver = packs_receiver, states, predictor, context] {
      return receiver->retrainPredictor(states, predictor, context);
    });
    feedbackInProgress = false;
    if (!saved) {
      tcp_anomaly_reader->start();
      statusBar()->showMessage(tr("Could not save the TCP false alarm correction."));
      return;
    }
    alert->setData(persisted, true);
  }
  retireAlert(*table, *alert, tcp_anomaly_reader, nullptr);
}

void MainWindow::on_pushButtonFalseAlarmFlow_clicked() {
  if (feedbackInProgress || settingsTask.running())
    return;
  auto *table = ui->tableWidgetFlowDetAnom;
  const int row = table->currentRow();
  if (row < 0)
    return;
  auto *alert = table->item(row, 0);
  constexpr int persisted = Qt::UserRole + 2;
  flow_anomaly_reader->stop();
  if (!alert->data(persisted).toBool()) {
    const auto version = flow_anomaly_reader->modelVersionForRow(row);
    auto sample = flow_anomaly_reader->getSample(row);
    if (!sample) {
      flow_anomaly_reader->start();
      statusBar()->showMessage(tr("The evidence for this alert is unavailable."));
      return;
    }
    if (version && version != packs_receiver->currentFlowModelVersion()) {
      retireAlert(*table, *alert, nullptr, flow_anomaly_reader,
                  tr("This alert belongs to a previous flow model. Its automatic rule was withdrawn."));
      return;
    }
    QString error;
    if (!SampleSom::save(AdsPaths::file("flow.samples"), {sample.get()}, packs_receiver->sampleReferenceWindow(),
                         true, true, error)) {
      flow_anomaly_reader->start();
      statusBar()->showMessage(error);
      return;
    }
    alert->setData(persisted, true);
    runResponsive([&] { packs_receiver->reloadFlowModel(); });
    refreshSomColors();
  }
  retireAlert(*table, *alert, nullptr, flow_anomaly_reader);
}

void MainWindow::retireAlert(QTableWidget &table, QTableWidgetItem &alert, AnomalyReaderTcp *tcpReader,
                             AnomalyReaderFlow *flowReader, const QString &message) {
  feedbackInProgress = true;
  automaticRules->revokeAsync(alert, [this, &table, &alert, tcpReader, flowReader, message](bool revoked) {
    feedbackInProgress = false;
    if (tcpReader)
      tcpReader->start();
    if (flowReader)
      flowReader->start();
    if (!revoked) {
      statusBar()->showMessage(tr("Removal of the automatic rule can be retried."));
      return;
    }
    table.removeRow(table.row(&alert));
    if (message.isEmpty())
      statusBar()->clearMessage();
    else
      statusBar()->showMessage(message);
  });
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
