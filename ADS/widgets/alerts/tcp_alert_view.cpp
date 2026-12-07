/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "tcp_alert_view.h"
#include "alert_table.h"
#include "../../../Runtime/application.h"

#include <QHostAddress>
#include <QtEndian>

TcpAlertView::TcpAlertView(QObject *parent, QTableWidget *anomalies, AnomalyTcpFrame *painter)
    : QObject(parent), anomalies(anomalies), painter(painter) {}

void TcpAlertView::subscribe(AdsApplication &application) {
  connect(&application, &AdsApplication::detectorScore, this, [this](const DetectorScore &score) {
    if (score.detector == DetectorId::Pst)
      showScore(score.output.score);
  });
  connect(&application, &AdsApplication::detectorAlert, this, [this](const auto &event) {
    const auto &alert = event.alert;
    if (const auto *packet = std::get_if<TcpObservation>(&alert.result.detail))
      showAlert({{event.history, alert.time, alert.result.output.score},
                 packet->src_ip,
                 packet->src_port,
                 packet->dest_ip,
                 packet->dest_port});
  });
}

void TcpAlertView::showScore(double score) {
  painter->addPoint(score);
  painter->paintGraphic();
}

void TcpAlertView::showAlert(const AnomalyProcessing::TcpAlertUpdate &update) {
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
