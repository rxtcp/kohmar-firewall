/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "flow_alert_view.h"
#include "alert_table.h"
#include "../../../Runtime/application.h"

FlowAlertView::FlowAlertView(QObject *parent, QTableWidget *somTable, QTableWidget *anomalies,
                             AnomalyTcpFrame *painter)
    : QObject(parent), somTable(somTable), anomalies(anomalies), painter(painter),
      prevTime(QDateTime::currentDateTime()) {}

void FlowAlertView::subscribe(AdsApplication &application) {
  connect(&application, &AdsApplication::detectorScore, this, [this](const DetectorScore &score) {
    if (score.detector == DetectorId::Som)
      showScore(score.output.score, score.output.winner.value_or(-1));
  });
  connect(&application, &AdsApplication::detectorAlert, this, [this](const auto &event) {
    const auto &alert = event.alert;
    if (alert.result.detector == DetectorId::Som)
      showAlert({event.history, alert.time, alert.result.output.score});
  });
}

void FlowAlertView::showAlert(const AnomalyProcessing::AlertUpdate &update) {
  const auto &added = update.history;
  if (added.evicted)
    removeAlertRow(*anomalies, *added.evicted);
  const int row = anomalies->rowCount();
  anomalies->insertRow(row);
  anomalies->setItem(row, 0, new QTableWidgetItem(update.time.toString("hh:mm:ss")));
  anomalies->item(row, 0)->setData(Qt::UserRole, QVariant::fromValue(added.id));
  anomalies->setItem(row, 1, new QTableWidgetItem(QString::number(update.score)));
}

void FlowAlertView::showScore(double score, int winner) {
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

void renderSomMap(QTableWidget &table, const detection::SomMap &map) {
  table.setRowCount(map.rows);
  table.setColumnCount(map.columns);
  table.clearSelection();
  for (int row = 0; row < map.rows; ++row) {
    for (int column = 0; column < map.columns; ++column) {
      auto *cell = table.item(row, column);
      if (!cell) {
        cell = new QTableWidgetItem;
        table.setItem(row, column, cell);
      }
      const int index = row * map.columns + column;
      const auto opacity =
          static_cast<decltype(QColor{}.alphaF())>(map.cells.at(static_cast<std::size_t>(index)) / 100.);
      cell->setBackground(QColor::fromRgbF(1., 0., 0., opacity));
      const bool winner = map.winner && *map.winner == index;
      cell->setText(winner ? QStringLiteral("*") : QString());
      if (winner)
        cell->setSelected(true);
    }
  }
}

QString somCellText(const detection::SomCellDetails &cell) {
  QString text = "Anomaly : " + QString::number(cell.score) + "\n\n";
  text += "Vector blurred: \n";
  for (double weight : cell.weights)
    text += QString::number(weight < 10e-3 ? 0. : weight, 'g', 3) + "\n";
  return text;
}
