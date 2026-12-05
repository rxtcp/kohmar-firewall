/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef ANOMALY_READER_FLOW_H
#define ANOMALY_READER_FLOW_H

#include <QTableWidget>
#include <QTime>
#include <QTimer>

#include "anomaly_frame.h"
#include "anomaly_processing.h"

class AnomalyReaderFlow : public QObject {
  Q_OBJECT
public:
  AnomalyReaderFlow(QObject *parent, QTableWidget *somTable, QTableWidget *anomalies,
                    AnomalyProcessing &processing, AnomalyTcpFrame *painter,
                    AnomalyProcessing::Settings settings);

  void start();
  void stop();
  void processPending();

private:
  void showScore(double score, int winner);

  QTableWidget *somTable;
  QTableWidget *anomalies;
  AnomalyProcessing &processing;
  AnomalyTcpFrame *painter;
  AnomalyProcessing::Settings settings;
  QTimer timer;
  int old_i = 0;
  int old_j = 0;
  QDateTime prevTime;
};

#endif
