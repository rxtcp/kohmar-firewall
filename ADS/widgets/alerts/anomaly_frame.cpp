/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "anomaly_frame.h"
#include <QPainter>
#include <algorithm>
#include <cmath>

AnomalyTcpFrame::AnomalyTcpFrame(QObject *parent, int limit)
    : QFrame(qobject_cast<QWidget *>(parent)), anomalyLimit(limit) {
  auto colors = palette();
  colors.setColor(backgroundRole(), Qt::white);
  setPalette(colors);
  setAutoFillBackground(true);
}

void AnomalyTcpFrame::paintEvent(QPaintEvent *) {
  QPainter painter(this);
  painter.setPen(Qt::black);
  painter.drawRect(rect().adjusted(0, 0, -1, -1));
  const auto plot = rect().adjusted(20, 4, -4, -5);
  if (!plot.isValid())
    return;
  const auto height = [&](double value) { return plot.bottom() - qRound(value * (plot.height() - 1) / 100.); };
  painter.setFont(QFont("Arial", 7));
  for (int tick = 0; tick <= 100; tick += 10)
    painter.drawText(2, std::clamp(height(tick) + 3, plot.top(), plot.bottom()), QString::number(tick));

  painter.setPen(Qt::red);
  painter.drawLine(plot.left(), height(anomalyLimit), plot.right(), height(anomalyLimit));

  constexpr int spacing = 4;
  const int count = std::min(int(points.size()), (plot.width() - 1) / spacing + 1);
  QPolygon line;
  for (int i = 0; i < count; ++i)
    line << QPoint(plot.left() + i * spacing, height(points.at(points.size() - count + i)));
  painter.setPen(Qt::blue);
  if (line.size() == 1)
    painter.drawPoint(line.first());
  else if (!line.isEmpty())
    painter.drawPolyline(line);
}

void AnomalyTcpFrame::paintGraphic() { update(); }

void AnomalyTcpFrame::addPoint(double value) {
  if (!std::isfinite(value))
    return;
  value = std::clamp(value, 0., 100.);
  const auto now = QDateTime::currentDateTime();
  const auto elapsed = previousTime.msecsTo(now);
  if (!points.isEmpty() && elapsed >= 0 && elapsed < 100) {
    points.last() = std::max(value, points.last());
    return;
  }
  if (points.size() == 1024)
    points.removeFirst();
  points.append(value);
  previousTime = now;
}

void AnomalyTcpFrame::clear() {
  points.clear();
  previousTime = {};
  update();
}

void AnomalyTcpFrame::setLimit(int limit) {
  anomalyLimit = std::clamp(limit, 0, 100);
  update();
}
