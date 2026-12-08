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

  ui->recognizeButton->setEnabled(false);
  ui->trainButton->setEnabled(false);
  ui->initialWeights->addItem(tr("Loading SOM data."));
  operation.start(
      this,
      [] {
        SomDemoSession session;
        auto loaded = session.load();
        return std::pair{std::move(session), std::move(loaded)};
      },
      [this](auto result) {
        if (!result) {
          showLoadedModel({tr("Could not load SOM data."), {}});
          return;
        }
        session = std::move(result->first);
        showLoadedModel(result->second);
      });
}

void MainWindow::showLoadedModel(const SomDemoSession::LoadResult &loaded) {
  ui->initialWeights->clear();
  const auto *map = session.map();
  if (!map) {
    ui->initialWeights->addItem(loaded.trainingError);
    return;
  }
  ui->trainButton->setEnabled(true);
  if (!loaded.recognitionError.isEmpty())
    ui->initialWeights->addItem(loaded.recognitionError);

  for (int row = 0; row < SomDemoSession::rows; ++row) {
    for (int column = 0; column < SomDemoSession::columns; ++column) {
      ui->initialWeights->addItem(QString::number(map->cell(row, column)->coefficient(0)));
      ui->somGrid->setItem(row, column, new QTableWidgetItem);
    }
  }
}

MainWindow::~MainWindow() {
  stopping = true;
  operation.wait();
}

void MainWindow::on_trainButton_clicked() {
  if (!session.map() || operation.running())
    return;
  ui->trainButton->setEnabled(false);
  ui->recognizeButton->setEnabled(false);
  ui->recognitionResult->clear();
  ui->recognitionResult->addItem(tr("Training SOM."));
  operation.start(
      this,
      [this] {
        QString error;
        auto map = session.train(error, stopping);
        return std::pair{std::move(map), std::move(error)};
      },
      [this](auto result) {
        ui->trainButton->setEnabled(true);
        if (!result || !result->first) {
          ui->recognitionResult->clear();
          ui->recognitionResult->addItem(result ? result->second : tr("Could not train the SOM."));
          return;
        }
        ui->recognizeButton->setEnabled(session.install(std::move(result->first)));
        showTrainedModel();
      });
}

void MainWindow::showTrainedModel() {
  ui->trainedWeights->clear();
  ui->recognitionResult->clear();
  const auto *map = session.map();

  for (int row = 0; row < SomDemoSession::rows; ++row) {
    for (int column = 0; column < SomDemoSession::columns; ++column) {
      const auto *cell = map->cell(row, column);
      ui->trainedWeights->addItem(QString::number(cell->coefficient(0)));
      auto *item = ui->somGrid->item(row, column);
      const auto opacity = static_cast<decltype(QColor{}.alphaF())>(cell->getAnomaly() / 100.);
      item->setBackground(QColor::fromRgbF(1.0, 0, 0, opacity));
      item->setText(QString());
    }
  }
}

void MainWindow::on_somGrid_cellClicked(int row, int column) {
  const auto *map = session.map();
  const auto *cell = map ? map->cell(row, column) : nullptr;
  if (!cell)
    return;
  QMessageBox message;
  message.setText(QString::number(cell->getAnomaly()));
  message.exec();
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
