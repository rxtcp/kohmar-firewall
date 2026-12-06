#include "mainwindow.h"
#include "ui_mainwindow.h"

#include <QMessageBox>

MainWindow::MainWindow(QWidget *parent) : QMainWindow(parent), ui(std::make_unique<Ui::MainWindow>()) {
  ui->setupUi(this);
  for (int row = 0; row < SomDemoSession::rows; ++row) {
    ui->somGrid->insertRow(row);
    ui->somGrid->setRowHeight(row, 30);
  }
  for (int column = 0; column < SomDemoSession::columns; ++column) {
    ui->somGrid->insertColumn(column);
    ui->somGrid->setColumnWidth(column, 30);
  }

  const auto loaded = session.load();
  const auto *map = session.map();
  ui->recognizeButton->setEnabled(false);
  if (!map) {
    ui->trainButton->setEnabled(false);
    ui->initialWeights->addItem(loaded.trainingError);
    return;
  }
  if (!loaded.recognitionError.isEmpty())
    ui->initialWeights->addItem(loaded.recognitionError);

  for (int row = 0; row < SomDemoSession::rows; ++row) {
    for (int column = 0; column < SomDemoSession::columns; ++column) {
      ui->initialWeights->addItem(QString::number(map->cell(row, column)->coefficient(0)));
      ui->somGrid->setItem(row, column, new QTableWidgetItem);
    }
  }
}

MainWindow::~MainWindow() = default;

void MainWindow::on_trainButton_clicked() {
  if (!session.map())
    return;
  ui->recognizeButton->setEnabled(session.train());
  ui->trainedWeights->clear();
  ui->recognitionResult->clear();
  const auto *map = session.map();

  for (int row = 0; row < SomDemoSession::rows; ++row) {
    for (int column = 0; column < SomDemoSession::columns; ++column) {
      const auto *cell = map->cell(row, column);
      ui->trainedWeights->addItem(QString::number(cell->coefficient(0)));
      auto *item = ui->somGrid->item(row, column);
      item->setBackground(QColor::fromRgbF(1.0, 0, 0, cell->getAnomaly() / 100));
      item->setText(QString());
    }
  }
}

void MainWindow::on_somGrid_cellClicked(int row, int column) {
  if (const auto *map = session.map()) {
    QMessageBox message;
    message.setText(QString::number(map->cell(row, column)->getAnomaly()));
    message.exec();
  }
}

void MainWindow::on_somGrid_cellActivated(int row, int column) { on_somGrid_cellClicked(row, column); }

void MainWindow::on_recognizeButton_clicked() {
  if (!ui->recognizeButton->isEnabled())
    return;
  const auto result = session.recognize();
  if (!result)
    return;
  const auto *cell = session.map()->cell(result->row, result->column);
  ui->recognitionResult->clear();
  for (auto *item : ui->somGrid->findItems("w", Qt::MatchExactly))
    item->setText(QString());
  ui->recognitionResult->addItem("WINNER:");
  ui->recognitionResult->addItem("Anomaly = " + QString::number(result->score));
  ui->recognitionResult->addItem("Koeffs:");
  for (int coefficient = 0; coefficient < cell->getDimension(); ++coefficient)
    ui->recognitionResult->addItem(QString::number(cell->coefficient(coefficient)));
  ui->somGrid->item(result->row, result->column)->setText("w");
}
