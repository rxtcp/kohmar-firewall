/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef ANOMALYREADER_H
#define ANOMALYREADER_H

#include <QTableWidget>
#include <QTime>
#include <QTimer>

#include "anomaly_frame.h"
#include "anomaly_processing.h"

class AnomalyReaderTcp : public QObject {
  Q_OBJECT
public:
  AnomalyReaderTcp(QObject *parent, QTableWidget *anomalies, AnomalyProcessing &processing,
                   AnomalyTcpFrame *painter, AnomalyProcessing::Settings settings, const int &dropPorts);

  void start();
  void stop();
  void processPending();

private:
  QTableWidget *anomalies;
  AnomalyProcessing &processing;
  AnomalyTcpFrame *painter;
  AnomalyProcessing::Settings settings;
  const int &dropPorts;
  QTimer timer;
};

#endif
