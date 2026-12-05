/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "anomaly_reader_tcp.h"
#include "alert_table.h"

#include <QHostAddress>
#include <QtEndian>

AnomalyReaderTcp::AnomalyReaderTcp(QObject *parent, QTableWidget *anomalies, AnomalyTcpFrame *painter)
    : QObject(parent), anomalies(anomalies), painter(painter) {}

void AnomalyReaderTcp::showScore(double score) {
  painter->addPoint(score);
  painter->paintGraphic();
}

void AnomalyReaderTcp::showAlert(const AnomalyProcessing::TcpAlertUpdate &update) {
  const auto &added = update.alert.history;
  const QStringList values{update.alert.time.toString("hh:mm:ss"),
                           QString::number(update.alert.score),
                           QHostAddress(qFromBigEndian(update.source)).toString(),
                           QString::number(update.sourcePort),
                           QHostAddress(qFromBigEndian(update.destination)).toString(),
                           QString::number(update.destinationPort)};
  if (added.evicted)
    removeAlertRow(*anomalies, *added.evicted);
  const int row = anomalies->rowCount();
  anomalies->insertRow(row);
  for (int column = 0; column < values.size(); ++column)
    anomalies->setItem(row, column, new QTableWidgetItem(values.at(column)));
  anomalies->item(row, 0)->setData(Qt::UserRole, QVariant::fromValue(added.id));
}
