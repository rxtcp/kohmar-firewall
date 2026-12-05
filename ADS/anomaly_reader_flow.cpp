/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "anomaly_reader_flow.h"
#include "alert_table.h"

AnomalyReaderFlow::AnomalyReaderFlow(QObject *parent, QTableWidget *somTable, QTableWidget *anomalies,
                                     AnomalyProcessing &processing, AnomalyTcpFrame *painter,
                                     AnomalyProcessing::Settings settings)
    : QObject(parent), somTable(somTable), anomalies(anomalies), processing(processing), painter(painter),
      settings(settings), prevTime(QDateTime::currentDateTime()) {
  timer.setInterval(100);
  connect(&timer, &QTimer::timeout, this, &AnomalyReaderFlow::processPending);
}

void AnomalyReaderFlow::start() { timer.start(); }

void AnomalyReaderFlow::stop() { timer.stop(); }

void AnomalyReaderFlow::processPending() {
  processing.processFlow(
      settings, [this](double score, int winner) { showScore(score, winner); },
      [this](const AnomalyProcessing::AlertUpdate &update) {
        const auto &added = update.history;
        if (added.evicted)
          removeAlertRow(*anomalies, *added.evicted);
        const int row = anomalies->rowCount();
        anomalies->insertRow(row);
        anomalies->setItem(row, 0, new QTableWidgetItem(update.time.toString("hh:mm:ss")));
        anomalies->item(row, 0)->setData(Qt::UserRole, QVariant::fromValue(added.id));
        anomalies->setItem(row, 1, new QTableWidgetItem(QString::number(update.score)));
      });
}

void AnomalyReaderFlow::showScore(double score, int winner) {
  painter->addPoint(score);
  painter->paintGraphic();

  const auto elapsed = qAbs(QDateTime::currentDateTime().msecsTo(prevTime));
  const int columns = somTable->columnCount();
  if (elapsed > 500 && columns > 0 && winner >= 0 && winner < somTable->rowCount() * columns) {
    somTable->clearSelection();
    const int row = winner / columns;
    const int column = winner % columns;
    const auto index = somTable->model()->index(row, column);
    if (auto *previous = somTable->item(old_i, old_j))
      previous->setText("");
    if (auto *winnerItem = somTable->item(row, column))
      winnerItem->setText("*");
    old_i = row;
    old_j = column;

    somTable->selectionModel()->select(index, QItemSelectionModel::Select);
    somTable->update(index);

    prevTime = QDateTime::currentDateTime();
  }
}
