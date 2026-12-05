/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef ANOMALYREADER_H
#define ANOMALYREADER_H

#include <QTableWidget>
#include <QTime>

#include "anomaly_frame.h"
#include "../Detection/application/anomaly_processing.h"

class AnomalyReaderTcp : public QObject {
  Q_OBJECT
public:
  AnomalyReaderTcp(QObject *parent, QTableWidget *anomalies, AnomalyTcpFrame *painter);

  void showScore(double score);
  void showAlert(const AnomalyProcessing::TcpAlertUpdate &update);

private:
  QTableWidget *anomalies;
  AnomalyTcpFrame *painter;
};

#endif
