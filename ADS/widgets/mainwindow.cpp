/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "mainwindow.h"
#include "experiments/experiments_window.h"
#include "rules/firewall_rules_view.h"
#include "settings/ads_settings_dialog.h"
#include "alerts/alert_table.h"
#include "alerts/flow_alert_view.h"
#include "alerts/tcp_alert_view.h"
#include "training/learning_flow_dialog.h"
#include "training/learning_tcp_dialog.h"
#include "ui_mainwindow.h"

#include <QApplication>
#include <QCloseEvent>
#include <QDebug>
#include <QDockWidget>
#include <QScrollArea>
#include <QHeaderView>
#include <QMessageBox>
#include <QPushButton>
#include <QStatusBar>
#include <QTimer>
#include <QVBoxLayout>
#include <algorithm>

namespace {

QString feedbackErrorMessage(const detection::FeedbackError &error) {
  using Reason = detection::FeedbackError::Reason;
  if (!error.detail.isEmpty())
    return error.path.isEmpty() ? error.detail : MainWindow::tr("%1 (%2)").arg(error.detail, error.path);
  switch (error.reason) {
  case Reason::InvalidRecord:
    return MainWindow::tr("The detector feedback record is invalid.");
  case Reason::ModelUnavailable:
    return MainWindow::tr("The TCP model for this alert is unavailable.");
  case Reason::SamplesBusy:
    return MainWindow::tr("The training sample is in use: %1").arg(error.path);
  case Reason::SamplesChanged:
    return MainWindow::tr("The training sample has changed: %1").arg(error.path);
  case Reason::PreviousFlowModel:
    return MainWindow::tr("The observation belongs to an earlier SOM model.");
  case Reason::Unsupported:
    return MainWindow::tr("This detector does not support correction.");
  case Reason::WriteFailed:
  case Reason::Interrupted:
    break;
  }
  return {};
}

QString settingsRejectionMessage(DetectionSettings::Rejection reason) {
  switch (reason) {
  case DetectionSettings::Rejection::Stopping:
    return QObject::tr("The application is stopping.");
  case DetectionSettings::Rejection::Busy:
    return QObject::tr("Settings are already being applied.");
  case DetectionSettings::Rejection::OutOfRange:
    return QObject::tr("The requested settings are out of range.");
  }
  return {};
}

QString settingsUpdateMessage(const detection::SettingsUpdate &result) {
  using Failure = detection::SettingsUpdate::Failure;
  switch (*result.failure) {
  case Failure::Interrupted:
    return QObject::tr("The operation ended before applying the settings.");
  case Failure::TrainingFileBusy:
    return QObject::tr("The SOM training file is in use.");
  case Failure::ModelPreparationFailed:
    return result.detail;
  case Failure::SaveFailed:
    return QObject::tr("Could not save ADS settings in %1. %2").arg(result.path, result.detail);
  }
  return {};
}
} // namespace

MainWindow::MainWindow(QWidget *parent, AdsApplication &application)
    : QMainWindow(parent), ui(new Ui::MainWindow), application(application) {
  qDebug() << "setup ui";
  // UI
  ui->setupUi(this);
  connect(ui->actionExperiments, &QAction::triggered, this, [this] {
    if (!experimentsWindow) {
      experimentsWindow = new experiments::ExperimentsWindow(this);
      connect(experimentsWindow, &experiments::ExperimentsWindow::closedAfterTask, this, [this] {
        if (std::exchange(closeAfterExperiments, false))
          QTimer::singleShot(0, this, &QWidget::close);
      });
    }
    experimentsWindow->show();
    experimentsWindow->raise();
    experimentsWindow->activateWindow();
  });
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

  firewallRules = std::make_unique<FirewallRulesView>(*this, *ui, application);

  connect(ui->actionSettings, &QAction::triggered, this, &MainWindow::showSettings);
  connect(ui->rules, &QAction::triggered, this, &MainWindow::showRulesForm);
  connect(ui->run_stop_action, &QAction::triggered, this, &MainWindow::run_pause_firewall);
  connect(ui->actionTCP, &QAction::triggered, this, &MainWindow::learnTcp);
  connect(ui->actionFlow, &QAction::triggered, this, &MainWindow::learnFlow);
  connect(ui->about, &QAction::triggered, this, &MainWindow::showAbout);

  auto *tcp = new TcpAlertView(this, ui->tableWidgetTCPDetAnom, tcp_anomaly_frame);
  auto *flow = new FlowAlertView(this, ui->tableWidgetSOM, ui->tableWidgetFlowDetAnom, flow_anomaly_frame);
  tcp->subscribe(application);
  flow->subscribe(application);
  connect(&application, &AdsApplication::detectorAlert, this, [this](const auto &event) {
    const auto detector = event.alert.result.detector;
    if (detector != DetectorId::Pst && detector != DetectorId::Som)
      showRegisteredAlert(event);
  });
}

MainWindow::~MainWindow() {
  firewallRules.reset();
  delete ui;
}

void MainWindow::showRulesForm() { firewallRules->show(); }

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
      application.settings().apply(requested, [this, self = QPointer<MainWindow>(this)](const auto &result) {
        if (!self)
          return;
        ui->actionSettings->setEnabled(true);
        ui->actionFlow->setEnabled(true);
        if (result.applied()) {
          const auto &settings = application.settings().values();
          tcp_anomaly_frame->setLimit(settings.tcpThreshold);
          flow_anomaly_frame->setLimit(settings.flowThreshold);
          refreshSomColors();
          statusBar()->clearMessage();
        } else {
          statusBar()->showMessage(tr("%1 Active SOM model version %2.")
                                       .arg(settingsUpdateMessage(result))
                                       .arg(quint64(result.modelVersion)));
        }
        emit settingsApplied();
      });
  if (error) {
    statusBar()->showMessage(settingsRejectionMessage(*error));
    return;
  }
  ui->actionSettings->setEnabled(false);
  ui->actionFlow->setEnabled(false);
  statusBar()->showMessage(tr("Applying ADS settings."));
}

void MainWindow::run_pause_firewall() { firewallRules->toggleFiltering(); }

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
          if (result.flowModel && !result.flowModel->error.isEmpty())
            statusBar()->showMessage(result.flowModel->error);
          else
            statusBar()->clearMessage();
          break;
        case Status::PreviousFlowModel:
          removeAlertRow(table, id);
          statusBar()->showMessage(
              tr("This alert belongs to a previous flow model. Its automatic rule was withdrawn."));
          break;
        case Status::SaveFailed: {
          const auto summary = tr("Could not save the false alarm correction.");
          const auto detail = result.error ? feedbackErrorMessage(*result.error) : QString{};
          statusBar()->showMessage(detail.isEmpty() ? summary : summary + ' ' + detail);
          break;
        }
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

void MainWindow::closeEvent(QCloseEvent *event) {
  if (experimentsWindow && experimentsWindow->isVisible() && !experimentsWindow->close()) {
    closeAfterExperiments = experimentsWindow->closingAfterTask();
    event->ignore();
    return;
  }
  QMainWindow::closeEvent(event);
}
