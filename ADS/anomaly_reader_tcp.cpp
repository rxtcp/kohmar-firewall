/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "anomaly_reader_tcp.h"
#include "alert_table.h"

AnomalyReaderTcp::AnomalyReaderTcp(QObject *parent, QTableWidget *anomalies, AnomalyProcessing &processing,
                                   AnomalyTcpFrame *painter, AnomalyProcessing::Settings settings,
                                   const int &dropPorts)
    : QObject(parent), anomalies(anomalies), processing(processing), painter(painter), settings(settings),
      dropPorts(dropPorts) {
  timer.setInterval(5);
  connect(&timer, &QTimer::timeout, this, &AnomalyReaderTcp::processPending);
}

void AnomalyReaderTcp::start() { timer.start(); }

void AnomalyReaderTcp::stop() { timer.stop(); }

void AnomalyReaderTcp::processPending() {
  processing.processTcp(
      settings, dropPorts,
      [this](double score) {
        painter->addPoint(score);
        painter->paintGraphic();
      },
      [this](const AnomalyProcessing::TcpAlertUpdate &update) {
        const auto &added = update.alert.history;
        const QStringList values{update.alert.time.toString("hh:mm:ss"),
                                 QString::number(update.alert.score),
                                 update.source,
                                 QString::number(update.sourcePort),
                                 update.destination,
                                 QString::number(update.destinationPort)};
        if (added.evicted)
          removeAlertRow(*anomalies, *added.evicted);
        const int row = anomalies->rowCount();
        anomalies->insertRow(row);
        for (int column = 0; column < values.size(); ++column)
          anomalies->setItem(row, column, new QTableWidgetItem(values.at(column)));
        anomalies->item(row, 0)->setData(Qt::UserRole, QVariant::fromValue(added.id));
      });
}
