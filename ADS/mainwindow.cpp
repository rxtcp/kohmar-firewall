/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "mainwindow.h"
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
  SelfOrganizedMap *som = _packs_receiver->getSOM();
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

  QColor color;
  for (int i = 0; i < N; i++) {
    for (int j = 0; j < M; j++) {
      color.setRgbF(1.0, 0, 0, som->getNeuron(i, j)->getAnomaly() / 100);
      som_table->item(i, j)->setBackgroundColor(color);
    }
  }

  // SEMAPHORES
  sem_dynamic_rules = new UnixSemaphore();
  sem_settings_tcp = new UnixSemaphore();

  nlManager = mng;
  packs_receiver = _packs_receiver;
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
  flow_drop_ports = 0;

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
  user_rules = QFileInfo::exists("../Common/db_firewall.sqlite")
                   ? DbManager::getRulesFromDb()
                   : new QList<Rule *>();
  ads_rules = new QList<Rule *>();

  connect(ui->menu_2->actions()[0], SIGNAL(triggered()), this,
          SLOT(showSettings()));
  connect(ui->menu_3->actions()[0], SIGNAL(triggered()), this,
          SLOT(showRulesForm()));
  // connect(ui->menu_3->actions()[1], SIGNAL(triggered()), this,
  // SLOT(run_pause_firewall()));
  connect(ui->menu_4->actions()[0], SIGNAL(triggered()), this,
          SLOT(learnTcp()));
  connect(ui->menu_4->actions()[1], SIGNAL(triggered()), this,
          SLOT(learnFlow()));
  connect(ui->menu->actions()[0], SIGNAL(triggered()), this, SLOT(showAbout()));

  qDebug() << "main: nl maenagr";

  if (nlManager && nlManager->getDynamicRulesFromKernel(ads_rules))
    loadRulesToKernel();

  id_rule_dynamic = -1;
  for (const auto *rule : *ads_rules) {
    if (rule->id_rule > std::numeric_limits<int>::min())
      id_rule_dynamic = std::min(id_rule_dynamic, rule->id_rule - 1);
  }

  first_generated_rule_id = id_rule_dynamic;

  qDebug() << "main: start readers";

  // READERS
  tcp_anomaly_reader = new AnomalyReaderTcp(
      this, ui->tableWidgetTCPDetAnom, ui->tableWidgetGenRules, packs_receiver,
      tcp_anomaly_frame, ads_rules, nlManager, &tcp_anomaly_limit,
      sem_dynamic_rules, &tcp_gen_rules, sem_settings_tcp, &tcp_drop_ports,
      &id_rule_dynamic);

  flow_anomaly_reader = new AnomalyReaderFlow(
      this, ui->tableWidgetSOM, ui->tableWidgetFlowDetAnom,
      ui->tableWidgetGroupRules, packs_receiver, flow_anomaly_frame, ads_rules,
      nlManager, &flow_anomaly_limit, sem_dynamic_rules, &flow_gen_rules,
      sem_settings_tcp, &flow_drop_ports, &id_rule_dynamic);

  tcp_anomaly_reader->start();
  flow_anomaly_reader->start();
}

MainWindow::~MainWindow() {
  tcp_anomaly_reader->stop();
  flow_anomaly_reader->stop();
  packs_receiver->stop();

  if (nlManager) {
    for (const auto *rule : *ads_rules) {
      if (rule->id_rule <= first_generated_rule_id && rule->id_rule > id_rule_dynamic)
        nlManager->deleteRuleFromKernel(rule);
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
  form->setAttribute(Qt::WA_DeleteOnClose);
  form->setWindowFlags(((form->windowFlags() | Qt::Window | Qt::CustomizeWindowHint) &
                        ~Qt::WindowMaximizeButtonHint));
  form->setFixedSize(form->size());
  form->show();
}

void MainWindow::on_MainWindow_destroyed() {}

void MainWindow::loadRulesToKernel() {
  bool savedRulesLoaded = true;
  for (const auto *rule : *user_rules) {
    if (!nlManager->sendRuleToKernel(rule) && !nlManager->updateRuleInKernel(rule))
      savedRulesLoaded = false;
  }
  if (!savedRulesLoaded)
    statusBar()->showMessage(tr("The kernel did not accept some saved rules."));
}

void MainWindow::learnTcp() {
  LearningTcpDialog *form = new LearningTcpDialog(0, packs_receiver);
  form->setWindowFlags(((form->windowFlags() | Qt::CustomizeWindowHint) &
                        ~Qt::WindowMaximizeButtonHint &
                        ~Qt::WindowCloseButtonHint));
  form->setFixedSize(form->size());
  form->exec();
}

void MainWindow::learnFlow() {
  LearningFlowDialog *form = new LearningFlowDialog(0, packs_receiver);
  form->setWindowFlags(((form->windowFlags() | Qt::CustomizeWindowHint) &
                        ~Qt::WindowMaximizeButtonHint &
                        ~Qt::WindowCloseButtonHint));
  form->setFixedSize(form->size());
  form->exec();
}

void MainWindow::showSettings() {
  AdsSettingsDialog *form = new AdsSettingsDialog(
      0, sem_settings_tcp, &tcp_depth, &tcp_anomaly_limit, &tcp_gen_rules,
      &tcp_drop_ports, &flow_anomaly_limit, &flow_gen_rules,
      &flow_packs_max_count);

  form->setWindowFlags(((form->windowFlags() | Qt::CustomizeWindowHint) &
                        ~Qt::WindowMaximizeButtonHint));
  form->setFixedSize(form->size());

  if (form->exec()) {
    tcp_anomaly_frame->setLimit(tcp_anomaly_limit);
    flow_anomaly_frame->setLimit(flow_anomaly_limit);
    packs_receiver->setFlowPacksMaxCount(flow_packs_max_count);

    QSaveFile file("ads.settings");
    if (file.open(QIODevice::WriteOnly | QIODevice::Text)) {
      QTextStream out(&file);
      out << "tcp_anomaly_depth=" << tcp_depth << '\n'
          << "tcp_anomaly_limit=" << tcp_anomaly_limit << '\n'
          << "tcp_generate_rules=" << (tcp_gen_rules ? "true" : "false") << '\n'
          << "tcp_drop_ports=" << tcp_drop_ports << '\n'
          << "flow_packs_max_count=" << flow_packs_max_count << '\n'
          << "flow_min_count_packs_in_conn=" << flow_min_count_packs_in_conn << '\n'
          << "flow_anomaly_limit=" << flow_anomaly_limit << '\n'
          << "flow_generate_rules=" << (flow_gen_rules ? "true" : "false") << '\n';
      out.flush();
      if (out.status() == QTextStream::Ok && file.commit())
        return;
    }
    qWarning() << "Could not save ADS settings:" << file.errorString();
  }
}

void MainWindow::run_pause_firewall() {
  Command com{};

  if (run_pause == false) {
    run_pause = true;
    ui->run_stop_action->setText("Pause");

    com.action = START_COMMAND;
  } else {
    run_pause = false;
    ui->run_stop_action->setText("Continue");

    com.action = PAUSE_COMMAND;
  }

  if (nlManager)
    nlManager->sendCommand(com);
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
    const auto states = ui->tableWidgetTCPDetAnom->item(cur_row, 6)->text().toLatin1();
    int predictor = ui->tableWidgetTCPDetAnom->item(cur_row, 7)->text().toInt();
    packs_receiver->retrainPredictor(states, predictor);
    ui->tableWidgetTCPDetAnom->removeRow(cur_row);
  }
}

void MainWindow::on_pushButtonFalseAlarmFlow_clicked() {
  int cur_row = ui->tableWidgetFlowDetAnom->currentRow();
  if (cur_row >= 0) {
    int numAnomaly =
        ui->tableWidgetFlowDetAnom->item(cur_row, 2)->text().toInt();
    SampleSom *smp = flow_anomaly_reader->getSample(numAnomaly);
    if (!smp)
      return;
    // packs_receiver->retrainSom(flow_anomaly_reader->getSample(numAnomaly));
    FILE *file = fopen("flow.samples", "a");

    if (!file) {
      QMessageBox msgBox;
      msgBox.setText("Unable to open a file for saving!");
      msgBox.exec();
      return;
    }

    fprintf(file, "%f\n", smp->getAnomaly());

    for (int i = 0; i < 8; i++) {
      fprintf(file, "%f\n", smp->getKoeff(i));
    }

    fprintf(file, "\n");

    fclose(file);
    ui->tableWidgetFlowDetAnom->removeRow(cur_row);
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
