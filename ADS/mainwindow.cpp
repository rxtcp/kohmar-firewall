/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "mainwindow.h"
#include "../Common/ads_paths.h"
#include "ui_mainwindow.h"

#include <QFileInfo>
#include <QSaveFile>
#include <QStatusBar>
#include <QTextStream>
#include <algorithm>
#include <limits>
//

MainWindow::MainWindow(QWidget *parent, NetLinkManager *mng,
                       PacksReceiver *_packs_receiver)
    : QMainWindow(parent), ui(new Ui::MainWindow) {
  qDebug() << "setup ui";
  // UI
  ui->setupUi(this);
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
  packs_receiver = _packs_receiver;
  SelfOrganizedMap *som = packs_receiver->getSOM();
  QTableWidget *som_table = ui->tableWidgetSOM;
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
  captureStatus->setText(packs_receiver->captureError());
  if (!packs_receiver->flowModelError().isEmpty())
    statusBar()->addPermanentWidget(new QLabel(packs_receiver->flowModelError(), this));
  auto *queueStatus = new QLabel(this);
  statusBar()->addPermanentWidget(queueStatus);
  auto *queueStatusTimer = new QTimer(this);
  connect(queueStatusTimer, &QTimer::timeout, this, [this, queueStatus] {
    const auto dropped = packs_receiver->droppedAnomalyCount();
    if (dropped)
      queueStatus->setText(tr("Anomaly results dropped: %1").arg(dropped));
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
  bool databaseLoaded = false;
  user_rules = QFileInfo::exists(AdsPaths::database())
                   ? DbManager::getRulesFromDb(&databaseLoaded)
                   : new QList<Rule *>();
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

  if (nlManager) {
    if (!nlManager->getDynamicRulesFromKernel(ads_rules))
      statusBar()->showMessage(tr("Could not read rules from the kernel."));
    else if (databaseLoaded)
      loadRulesToKernel();
  }

  id_rule_dynamic = -1;
  for (const auto *rule : *ads_rules) {
    if (rule->id_rule > std::numeric_limits<int>::min())
      id_rule_dynamic = std::min(id_rule_dynamic, rule->id_rule - 1);
  }

  first_generated_rule_id = id_rule_dynamic;
  automaticRules.reset(new AutomaticRules(*ads_rules, nlManager, id_rule_dynamic));
  connect(automaticRules.get(), &AutomaticRules::error, this, [this](const QString &message) {
    statusBar()->showMessage(message);
  });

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
}

MainWindow::~MainWindow() {
  tcp_anomaly_reader->stop();
  flow_anomaly_reader->stop();
  packs_receiver->stop();
  automaticRules->stop();

  if (nlManager) {
    for (const auto *rule : *ads_rules) {
      if (rule->id_rule <= first_generated_rule_id && rule->id_rule > id_rule_dynamic)
        nlManager->deleteMatchingRuleFromKernel(*rule);
    }
  }
  qDeleteAll(*user_rules);
  qDeleteAll(*ads_rules);
  delete user_rules;
  delete ads_rules;
  delete sem_dynamic_rules;
  delete sem_settings_tcp;
  delete ui;
}

void MainWindow::showRulesForm() {
  RulesForm *form =
      new RulesForm(this, user_rules, ads_rules, nlManager, sem_dynamic_rules);
  connect(automaticRules.get(), &AutomaticRules::changed, form, &RulesForm::reloadDynamicRules);
  connect(form, &RulesForm::dynamicRuleRemoved, this, [this](int id) {
    for (auto *table : {ui->tableWidgetGenRules, ui->tableWidgetGroupRules}) {
      for (int row = 0; row < table->rowCount(); ++row) {
        if (table->item(row, 0)->text().toLongLong() == -qint64(id)) {
          table->removeRow(row);
          break;
        }
      }
    }
  });
  form->setAttribute(Qt::WA_DeleteOnClose);
  form->setWindowFlags(((form->windowFlags() | Qt::Window | Qt::CustomizeWindowHint) &
                        ~Qt::WindowMaximizeButtonHint));
  form->setFixedSize(form->size());
  form->show();
}

void MainWindow::on_MainWindow_destroyed() {}

void MainWindow::loadRulesToKernel() {
  QList<Rule *> installed;
  if (!nlManager->getSavedRulesFromKernel(&installed)) {
    statusBar()->showMessage(tr("Could not read saved rules from the kernel."));
    return;
  }
  QMap<int, Rule *> desired;
  for (auto *rule : *user_rules) desired.insert(rule->id_rule, rule);
  bool savedRulesLoaded = true;
  for (auto *r : installed) {
    if (!desired.contains(r->id_rule) && !nlManager->deleteRuleFromKernel(r))
      savedRulesLoaded = false;
  }
  qDeleteAll(installed);
  for (const auto *rule : desired)
    if (!nlManager->sendRuleToKernel(rule) && !nlManager->updateRuleInKernel(rule))
      savedRulesLoaded = false;
  if (!savedRulesLoaded)
    statusBar()->showMessage(tr("The kernel did not accept some saved rules."));
}

void MainWindow::refreshSomColors() {
  auto *som = packs_receiver->getSOM();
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
  LearningTcpDialog dialog(this, packs_receiver);
  auto *form = &dialog;
  form->setWindowFlags(((form->windowFlags() | Qt::CustomizeWindowHint) &
                        ~Qt::WindowMaximizeButtonHint &
                        ~Qt::WindowCloseButtonHint));
  form->setFixedSize(form->size());
  form->exec();
}

void MainWindow::learnFlow() {
  LearningFlowDialog dialog(this, packs_receiver);
  auto *form = &dialog;
  form->setWindowFlags(((form->windowFlags() | Qt::CustomizeWindowHint) &
                        ~Qt::WindowMaximizeButtonHint &
                        ~Qt::WindowCloseButtonHint));
  form->setFixedSize(form->size());
  form->exec();
}

void MainWindow::showSettings() {
  TrainingParameters parameters = packs_receiver->trainingParameters();
  AdsSettingsDialog dialog(
      this, sem_settings_tcp, &tcp_depth, &tcp_anomaly_limit, &tcp_gen_rules,
      &tcp_drop_ports, &flow_anomaly_limit, &flow_gen_rules,
      &flow_packs_max_count, &parameters);
  auto *form = &dialog;

  form->setWindowFlags(((form->windowFlags() | Qt::CustomizeWindowHint) &
                        ~Qt::WindowMaximizeButtonHint));
  form->setFixedSize(form->size());

  if (form->exec()) {
    tcp_anomaly_frame->setLimit(tcp_anomaly_limit);
    flow_anomaly_frame->setLimit(flow_anomaly_limit);
    packs_receiver->applySettings(tcp_depth, flow_packs_max_count, parameters);
    refreshSomColors();

    QSaveFile file(AdsPaths::file("ads.settings"));
    if (file.open(QIODevice::WriteOnly | QIODevice::Text)) {
      QTextStream out(&file);
      out << "tcp_anomaly_depth=" << tcp_depth << '\n'
          << "tcp_anomaly_limit=" << tcp_anomaly_limit << '\n'
          << "tcp_generate_rules=" << (tcp_gen_rules ? "true" : "false") << '\n'
          << "tcp_drop_ports=" << tcp_drop_ports << '\n'
          << "flow_packs_max_count=" << flow_packs_max_count << '\n'
          << "flow_min_count_packs_in_conn=" << flow_min_count_packs_in_conn << '\n'
          << "flow_anomaly_limit=" << flow_anomaly_limit << '\n'
          << "flow_generate_rules=" << (flow_gen_rules ? "true" : "false") << '\n'
          << "tcp_feedback=" << parameters.tcpFeedback << '\n'
          << "som_iterations=" << parameters.somIterations << '\n'
          << "som_rate=" << parameters.somRate << '\n'
          << "som_radius=" << parameters.somRadius << '\n';
      out.flush();
      if (out.status() == QTextStream::Ok && file.commit())
        return;
    }
    qWarning() << "Could not save ADS settings:" << file.errorString();
  }
}

void MainWindow::run_pause_firewall() {
  Command command{};
  command.action = run_pause ? PAUSE_COMMAND : START_COMMAND;
  if (!nlManager || !nlManager->sendCommand(command)) {
    statusBar()->showMessage(tr("The kernel did not confirm the firewall state change."));
    return;
  }
  run_pause = !run_pause;
  ui->run_stop_action->setText(run_pause ? tr("Pause") : tr("Continue"));
  statusBar()->clearMessage();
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
  int cur_row = ui->tableWidgetTCPDetAnom->currentRow();
  if (cur_row >= 0) {
    if (!automaticRules->revoke(*ui->tableWidgetTCPDetAnom->item(cur_row, 0), *ui->tableWidgetGenRules)) {
      statusBar()->showMessage(tr("Could not remove the automatic rule for this alert."));
      return;
    }
    const auto states = ui->tableWidgetTCPDetAnom->item(cur_row, 6)->text().toLatin1();
    int predictor = ui->tableWidgetTCPDetAnom->item(cur_row, 7)->text().toInt();
    if (!packs_receiver->retrainPredictor(states, predictor)) {
      statusBar()->showMessage(tr("Could not save the TCP false alarm correction."));
      return;
    }
    ui->tableWidgetTCPDetAnom->removeRow(cur_row);
    statusBar()->clearMessage();
  }
}

void MainWindow::on_pushButtonFalseAlarmFlow_clicked() {
  int cur_row = ui->tableWidgetFlowDetAnom->currentRow();
  if (cur_row >= 0) {
    auto smp = flow_anomaly_reader->getSample(cur_row);
    if (!smp)
      return;
    if (!automaticRules->revoke(*ui->tableWidgetFlowDetAnom->item(cur_row, 0), *ui->tableWidgetGroupRules)) {
      statusBar()->showMessage(tr("Could not remove the automatic rule for this alert."));
      return;
    }
    QString error;
    if (!SampleSom::save(AdsPaths::file("flow.samples"), {smp.get()}, packs_receiver->sampleReferenceWindow(),
                         true, true, error)) {
      QMessageBox::warning(this, tr("Flow training"), error);
      return;
    }
    packs_receiver->correctFlowSample(*smp);
    refreshSomColors();
    ui->tableWidgetFlowDetAnom->removeRow(cur_row);
    statusBar()->clearMessage();
  }
}

void MainWindow::on_tableWidgetSOM_cellClicked(int row, int column) {
  QMessageBox msgBox;

  QString txt;

  Neuron *n = this->packs_receiver->getSOM()->getNeuron(row, column);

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
