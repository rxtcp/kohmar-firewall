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
#include "../Common/packsreceiver.h"

class AutomaticRules;

class AnomalyReaderFlow : public QObject {
  Q_OBJECT
public:
  AnomalyReaderFlow(QObject *parent, QTableWidget *somTable, QTableWidget *anomalies,
                    QTableWidget *generatedRules, PacksReceiver *receiver, AnomalyTcpFrame *painter,
                    AutomaticRules *automaticRules, int *limit, bool *generateRules,
                    UnixSemaphore *settings);

  void start();
  void stop();
  void processPending();
  std::unique_ptr<SampleSom> getSample(int row) const;
  quint64 modelVersionForRow(int row) const;

private:
  QTableWidget *somTable;
  QTableWidget *anomalies;
  QTableWidget *generatedRules;
  PacksReceiver *receiver;
  AnomalyTcpFrame *painter;
  AutomaticRules *automaticRules;
  int *limit;
  bool *generateRules;
  UnixSemaphore *settings;
  QTimer timer;
  int old_i = 0;
  int old_j = 0;
  QDateTime prevTime;
};

#endif
