/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "anomaly_reader_tcp.h"
#include "automatic_rules.h"

#include <QHostAddress>

AnomalyReaderTcp::AnomalyReaderTcp(
    QObject *parent, QTableWidget *anomalies, QTableWidget *generatedRules,
    PacksReceiver *receiver, AnomalyTcpFrame *painter, AutomaticRules *automaticRules,
    int *limit, bool *generateRules, UnixSemaphore *settings, int *dropPorts)
    : QObject(parent), anomalies(anomalies), generatedRules(generatedRules), receiver(receiver),
      painter(painter), automaticRules(automaticRules), limit(limit),
      generateRules(generateRules), settings(settings), dropPorts(dropPorts) {
  timer.setInterval(5);
  connect(&timer, &QTimer::timeout, this, &AnomalyReaderTcp::processPending);
}

void AnomalyReaderTcp::start() { timer.start(); }

void AnomalyReaderTcp::stop() { timer.stop(); }

void AnomalyReaderTcp::processPending() {
  AnomalyNodeTCP node{};
  for (int pending = 0; pending < 64 && receiver->getTcpAnomalyFromQueue(&node); ++pending) {
    painter->addPoint(node.anomaly);
    painter->paintGraphic();

    settings->wait();
    const int threshold = *limit;
    const bool generate = *generateRules;
    const int ports = *dropPorts;
    settings->post();
    if (node.anomaly < threshold)
      continue;

    const auto source = QHostAddress(ntohl(node.src_ip)).toString();
    const auto destination = QHostAddress(ntohl(node.dest_ip)).toString();
    const QStringList values{QTime::currentTime().toString("hh:mm:ss"), QString::number(node.anomaly),
                             source, QString::number(node.src_port), destination,
                             QString::number(node.dest_port), QString::fromLatin1(node.states),
                             QString::number(node.predictor)};
    if (anomalies->rowCount() >= AutomaticRules::alertHistoryLimit)
      anomalies->removeRow(0);
    const int row = anomalies->rowCount();
    anomalies->insertRow(row);
    for (int column = 0; column < values.size(); ++column)
      anomalies->setItem(row, column, new QTableWidgetItem(values.at(column)));
    anomalies->item(row, 6)->setData(Qt::UserRole, node.context);

    if (generate && automaticRules && node.direction) {
      const int sourcePort = ports == TCP_DROP_SRC_PORT_ONLY ? node.src_port : -1;
      const int destinationPort = ports == TCP_DROP_DEST_PORT_ONLY ? node.dest_port : -1;
      automaticRules->enqueue({0, node.direction, source, destination, sourcePort,
                               destinationPort, 1, _DROP, "-", "-"},
                              *anomalies->item(row, 0), *generatedRules);
    }
  }
}
