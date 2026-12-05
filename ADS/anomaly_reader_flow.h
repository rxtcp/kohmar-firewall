/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef ANOMALY_READER_FLOW_H
#define ANOMALY_READER_FLOW_H

#include <QTableWidget>
#include <QTime>

#include "anomaly_frame.h"
#include "../Detection/application/anomaly_processing.h"
#include "../Detection/domain/som_view.h"

void renderSomMap(QTableWidget &table, const detection::SomMap &map);
QString somCellText(const detection::SomCellDetails &cell);

class AnomalyReaderFlow : public QObject {
  Q_OBJECT
public:
  AnomalyReaderFlow(QObject *parent, QTableWidget *somTable, QTableWidget *anomalies,
                    AnomalyTcpFrame *painter);
  void showScore(double score, int winner);
  void showAlert(const AnomalyProcessing::AlertUpdate &update);

private:
  QTableWidget *somTable;
  QTableWidget *anomalies;
  AnomalyTcpFrame *painter;
  int old_i = 0;
  int old_j = 0;
  QDateTime prevTime;
};

#endif
