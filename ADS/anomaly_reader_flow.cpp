/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "anomaly_reader_flow.h"
#include "automatic_rules.h"

#include <QHostAddress>

AnomalyReaderFlow::AnomalyReaderFlow(
    QObject *parent, QTableWidget *somTable, QTableWidget *anomalies, QTableWidget *generatedRules,
    PacksReceiver *receiver, AnomalyTcpFrame *painter, AutomaticRules *automaticRules,
    int *limit, bool *generateRules, UnixSemaphore *settings)
    : QObject(parent), somTable(somTable), anomalies(anomalies), generatedRules(generatedRules),
      receiver(receiver), painter(painter), automaticRules(automaticRules), limit(limit),
      generateRules(generateRules), settings(settings), prevTime(QDateTime::currentDateTime()) {
  timer.setInterval(100);
  connect(&timer, &QTimer::timeout, this, &AnomalyReaderFlow::processPending);
}

void AnomalyReaderFlow::start() { timer.start(); }

void AnomalyReaderFlow::stop() { timer.stop(); }

void AnomalyReaderFlow::processPending() {
  AnomalyNodeFlow node{};
  for (int pending = 0; pending < 64 && receiver->getFlowAnomalyFromQueue(&node); ++pending) {
    painter->addPoint(node.anomaly);
    painter->paintGraphic();

    const auto d = qAbs(QDateTime::currentDateTime().msecsTo(prevTime));
    if (d > 500 && somTable->columnCount() > 0 && node.winner >= 0 &&
        node.winner < somTable->rowCount() * somTable->columnCount()) {
      somTable->clearSelection();
      int N = somTable->columnCount();
      int winner = node.winner;
      int wi = winner / N;
      int wj = winner - wi * N;
      QModelIndex index = somTable->model()->index(wi, wj);
      if (auto *previous = somTable->item(old_i, old_j))
        previous->setText("");
      if (auto *winnerItem = somTable->item(wi, wj))
        winnerItem->setText("*");
      old_i = wi;
      old_j = wj;

      somTable->selectionModel()->select(index, QItemSelectionModel::Select);
      somTable->update(index);

      prevTime = QDateTime::currentDateTime();
    }

    settings->wait();
    const int threshold = *limit;
    const bool generate = *generateRules;
    settings->post();
    if (node.anomaly < threshold)
      continue;

    if (anomalies->rowCount() >= AutomaticRules::alertHistoryLimit)
      anomalies->removeRow(0);
    const int row = anomalies->rowCount();
    anomalies->insertRow(row);
    anomalies->setItem(row, 0, new QTableWidgetItem(QTime::currentTime().toString("hh:mm:ss")));
    anomalies->setItem(row, 1, new QTableWidgetItem(QString::number(node.anomaly)));
    auto *sample = new QTableWidgetItem;
    sample->setData(Qt::UserRole, QVariant::fromValue(node));
    anomalies->setItem(row, 2, sample);

    if (generate && automaticRules && node.target.direction) {
      const auto source = QHostAddress(ntohl(node.target.source)).toString();
      const auto destination = QHostAddress(ntohl(node.target.destination)).toString();
      automaticRules->enqueue({0, node.target.direction, source, destination, -1, -1,
                               node.target.protocol, _DROP, "-", "-"},
                              *anomalies->item(row, 0), *generatedRules);
    }
  }
}

std::unique_ptr<SampleSom> AnomalyReaderFlow::getSample(int row) const {
  const auto *item = anomalies->item(row, 2);
  if (!item)
    return nullptr;
  const auto sample = item->data(Qt::UserRole);
  return sample.isValid() ? makeFlowSample(sample.value<AnomalyNodeFlow>()) : nullptr;
}

quint64 AnomalyReaderFlow::modelVersionForRow(int row) const {
  const auto *item = anomalies->item(row, 2);
  return item ? item->data(Qt::UserRole).value<AnomalyNodeFlow>().modelVersion : 0;
}
