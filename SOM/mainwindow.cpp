#include "mainwindow.h"
#include "ui_mainwindow.h"

#include <cmath>
#include <memory>
#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QSettings>
#include <QTextStream>

namespace {
QString dataFile(const QString &name) {
  if (QFileInfo::exists(name))
    return name;
  return QDir(QCoreApplication::applicationDirPath()).filePath(name);
}

std::unique_ptr<SampleSom> readRecognitionSample(QTextStream &stream, int dimension, int referenceWindow,
                                                 QString &error) {
  auto sample = std::make_unique<SampleSom>(dimension);
  for (int i = 0; i < dimension; ++i) {
    QString token;
    stream >> token;
    bool ok;
    // The distributed recognition vector uses a decimal comma.
    const double value = token.replace(',', '.').toDouble(&ok);
    if (!ok || !std::isfinite(value)) {
      error = QCoreApplication::translate("MainWindow", "Invalid value in toRecognize.dat");
      return {};
    }
    sample->setKoeff(i, value);
  }
  if (!stream.readAll().trimmed().isEmpty()) {
    error = QCoreApplication::translate("MainWindow", "Unexpected extra values in toRecognize.dat");
    return {};
  }
  if ((dimension == 8 || dimension == 9) && !sample->isValidFlow(referenceWindow)) {
    error = QCoreApplication::translate("MainWindow", "Invalid traffic features in toRecognize.dat");
    return {};
  }
  return sample;
}
}

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent), ui(new Ui::MainWindow) {
  ui->setupUi(this);

  /*createActions();
  createTrayIcon();

  connect(trayIcon, SIGNAL(activated(QSystemTrayIcon::ActivationReason)),
          this, SLOT(iconActivated(QSystemTrayIcon::ActivationReason)));

  trayIcon->show();*/

  N = 15, M = 15;

  for (int i = 0; i < N; i++) {
    ui->table->insertRow(i);
    ui->table->setRowHeight(i, 30);
  }

  for (int i = 0; i < M; i++) {
    ui->table->insertColumn(i);
    ui->table->setColumnWidth(i, 30);
  }
  QString error;
  list = SampleSom::loadFromFile(dataFile("flow.samples"), &error, &referenceWindow);
  if (list.isEmpty()) {
    ui->pushButton->setEnabled(false);
    ui->pushButton_2->setEnabled(false);
    ui->listWidget->addItem(error);
    return;
  }
  dimension = list.first()->getDimension();
  const QSettings settings(dataFile("ads.settings"), QSettings::IniFormat);
  training = readSomTrainingParameters(settings);
  const int configured = settings.value("flow_packs_max_count", 30).toInt();
  if (!referenceWindow)
    referenceWindow = configured >= 20 && configured <= SampleSom::maximumWindow ? configured : 30;
  loadToRecognizeVector();
  ui->pushButton_2->setEnabled(false);
  som = createMap();

  //------------------------------------------------------------------------------------------
  QTableWidgetItem *item = NULL;

  for (int i = 0; i < N; i++) {
    for (int j = 0; j < M; j++) {
      ui->listWidget->addItem(
          QString::number(som->getNeuron(i, j)->getKoeff(0)));

      item = new QTableWidgetItem();
      // item->setText("sfg");
      ui->table->setItem(i, j, item);
    }
  }
}

MainWindow::~MainWindow() {
  qDeleteAll(list);
  delete ui;
  // trayIcon->setVisible(false);
  // delete trayIcon;
}

std::unique_ptr<SelfOrganizedMap> MainWindow::createMap() const {
  return std::make_unique<SelfOrganizedMap>(N, M, dimension, training.somIterations,
      training.somRadius, 1., training.somRate, SelfOrganizedMap::flowScales(dimension, referenceWindow));
}

void MainWindow::on_pushButton_clicked() {
  QString str;
  QMessageBox msgBox;
  QColor color;
  // msgBox.setText(QString::number(ui->table->rowCount()));
  // msgBox.exec();

  // QTableWidgetItem * item = new QTableWidgetItem();
  // item->setText("sfg");
  // ui->table->setItem(0,0,item);

  ui->listWidget_2->clear();

  if (!som) return;
  som = createMap();
  som->learn(&list);
  ui->listWidget_3->clear();
  ui->pushButton_2->setEnabled(toRecognize != nullptr);

  for (int i = 0; i < N; i++) {
    for (int j = 0; j < M; j++) {
      str = QString::number(som->getNeuron(i, j)->getKoeff(0));
      ui->listWidget_2->addItem(
          QString::number(som->getNeuron(i, j)->getKoeff(0)));

      color.setRgbF(1.0, 0, 0, som->getNeuron(i, j)->getAnomaly() / 100);
      ui->table->item(i, j)->setBackground(color);
      ui->table->item(i, j)->setText(QString());
    }
  }
}

void MainWindow::on_table_cellClicked(int row, int column) {
  if (!som) return;
  QMessageBox msgBox;
  msgBox.setText(QString::number(som->getNeuron(row, column)->getAnomaly()));
  msgBox.exec();
}

void MainWindow::loadToRecognizeVector() {
  QFile file(dataFile("toRecognize.dat"));
  if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
    qDebug() << "Couldn't open the file.";
    return;
  }

  QTextStream stream(&file);
  QString error;
  auto sample = readRecognitionSample(stream, dimension, referenceWindow, error);
  if (!sample) {
    ui->listWidget->addItem(error);
    return;
  }
  toRecognize = std::move(sample);
  file.close();
}

void MainWindow::on_pushButton_2_clicked() {
  if (!som || !toRecognize || !ui->pushButton_2->isEnabled()) return;
  int winner = -1;
  const auto score = som->score(toRecognize.get(), &winner);
  if (winner < 0) return;

  int i, j;

  i = winner / M;
  j = winner % M;

  Neuron *res = som->getNeuron(i, j);

  ui->listWidget_3->clear();
  for (auto *item : ui->table->findItems("w", Qt::MatchExactly))
    item->setText(QString());
  ui->listWidget_3->addItem("WINNER:");
  ui->listWidget_3->addItem("Anomaly = " + QString::number(score));
  ui->listWidget_3->addItem("Koeffs:");

  for (int k = 0; k < dimension; k++)
    ui->listWidget_3->addItem(QString::number(res->getKoeff(k)));

  ui->table->item(i, j)->setText("w");
}

/*void MainWindow::setVisible(bool visible)
{
    minimizeAction->setEnabled(visible);
    maximizeAction->setEnabled(!isMaximized());
    restoreAction->setEnabled(isMaximized() || !visible);
    setVisible(visible);
}*/

/*void MainWindow::closeEvent(QCloseEvent *event)
{
    if (trayIcon->isVisible()) {
        QMessageBox::information(this, tr("Systray"),
                                 tr("The program will keep running in the "
                                    "system tray. To terminate the program, "
                                    "choose <b>Quit</b> in the context menu "
                                    "of the system tray entry."));
        hide();
        event->ignore();
    }
}
*/
/*void MainWindow::iconActivated(QSystemTrayIcon::ActivationReason reason)
{
    switch (reason) {
    case QSystemTrayIcon::Trigger:
    default:
        ;
    }
}
*/
/*void MainWindow::createActions()
{
    minimizeAction = new QAction(tr("Mi&nimize"), this);
    connect(minimizeAction, SIGNAL(triggered()), this, SLOT(hide()));

    maximizeAction = new QAction(tr("Ma&ximize"), this);
    connect(maximizeAction, SIGNAL(triggered()), this, SLOT(showMaximized()));

    restoreAction = new QAction(tr("&Restore"), this);
    connect(restoreAction, SIGNAL(triggered()), this, SLOT(showNormal()));

    quitAction = new QAction(tr("&Quit"), this);
    connect(quitAction, SIGNAL(triggered()), qApp, SLOT(quit()));
}
*/
/*void MainWindow::createTrayIcon()
{
    trayIconMenu = new QMenu(this);
    trayIconMenu->addAction(minimizeAction);
    trayIconMenu->addAction(maximizeAction);
    trayIconMenu->addAction(restoreAction);
    trayIconMenu->addSeparator();
    trayIconMenu->addAction(quitAction);

    QIcon icon("icon.png");
    trayIcon = new QSystemTrayIcon(this);
    trayIcon->setIcon(icon);
    trayIcon->setContextMenu(trayIconMenu);
}
*/

void MainWindow::on_table_cellActivated(int row, int column)
{

}
