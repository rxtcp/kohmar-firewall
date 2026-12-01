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
#include "../Common/packsreceiver.h"

class AutomaticRules;

class AnomalyReaderTcp : public QObject {
  Q_OBJECT
public:
  AnomalyReaderTcp(QObject *parent, QTableWidget *anomalies, QTableWidget *generatedRules,
                   PacksReceiver *receiver, AnomalyTcpFrame *painter, AutomaticRules *automaticRules,
                   int *limit, bool *generateRules, UnixSemaphore *settings, int *dropPorts);

  void start();
  void stop();
  void processPending();

private:
  QTableWidget *anomalies;
  QTableWidget *generatedRules;
  PacksReceiver *receiver;
  AnomalyTcpFrame *painter;
  AutomaticRules *automaticRules;
  int *limit;
  bool *generateRules;
  UnixSemaphore *settings;
  int *dropPorts;
  QTimer timer;
};

#endif
