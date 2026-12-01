/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef MYFRAME_H
#define MYFRAME_H

#include <QDateTime>
#include <QFrame>
#include <QList>

class AnomalyTcpFrame : public QFrame {
  Q_OBJECT
public:
  explicit AnomalyTcpFrame(QObject *parent = nullptr, int limit = 40);
  void paintGraphic();
  void addPoint(double value);
  void setLimit(int limit);
  void clear();

private:
  void paintEvent(QPaintEvent *) override;
  int anomalyLimit;
  QList<double> points;
  QDateTime previousTime;
};

#endif
