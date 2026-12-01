/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "anomaly_frame.h"

AnomalyTcpFrame::AnomalyTcpFrame(QObject *parent, int _anomaly_limit)
    : QFrame((QWidget *)parent) {
  whatToDraw = 0;
  curX = 5;
  anomaly_limit = _anomaly_limit;

  QPalette palette = this->palette();
  palette.setColor(backgroundRole(), Qt::white);
  this->setPalette(palette);
  this->setAutoFillBackground(true);

  prevTime = QDateTime::currentDateTime();

  /*
  QScrollArea *scroll = new QScrollArea;

  QVBoxLayout *layout = new QVBoxLayout;
  layout->addWidget(scroll);

  this->setLayout(layout);
  */
}

void AnomalyTcpFrame::paintEvent(QPaintEvent *e) {
  switch (whatToDraw) {
  case 0: {
    QPainter p;    // our painter
    p.begin(this); // start painting the widget
    p.setPen(QPen(Qt::black, 1));
    p.drawLine(0, 0, this->width(), 0);
    p.drawLine(0, 0, 0, this->height());
    p.drawLine(this->width() - 1, 0, this->width() - 1, this->height() - 1);
    p.drawLine(0, this->height() - 1, this->width() - 1, this->height() - 1);
    p.setPen(QPen(Qt::red, 1));
    p.drawLine(0, this->height() - anomaly_limit * this->height() / 100,
               this->width() - 1,
               this->height() - anomaly_limit * this->height() / 100);
    p.end(); // painting done

    drawScale();
  } break;

  case 1: {
    QPainter p;    // our painter
    p.begin(this); // start painting the widget
    p.setPen(QPen(Qt::red, 1));
    p.drawLine(0, this->height() - anomaly_limit * this->height() / 100,
               this->width() - 1,
               this->height() - anomaly_limit * this->height() / 100);
    p.setPen(QPen(Qt::black, 1));
    p.drawLine(0, 0, this->width(), 0);
    p.drawLine(0, 0, 0, this->height());
    p.drawLine(this->width() - 1, 0, this->width() - 1, this->height() - 1);
    p.drawLine(0, this->height() - 1, this->width() - 1, this->height() - 1);

    // int width = this->width();
    // int height = this->height();

    p.setPen(QPen(Qt::blue, 1));
    for (int i = 1; i < points.size(); ++i)
      p.drawLine(points.at(i - 1), points.at(i));

    p.end(); // painting done

    drawScale();
  } break;
  }
}

void AnomalyTcpFrame::paintGraphic() {
  whatToDraw = 1;
  update();
}

void AnomalyTcpFrame::addPoint(double y) {
  const auto now = QDateTime::currentDateTime();
  const auto elapsed = prevTime.msecsTo(now);
  if (elapsed >= 0 && elapsed < 100) return;
  if (!points.isEmpty() && 4 * points.size() >= width()) {
    points.removeFirst();
    curX -= 4;
    for (auto &point : points) point.rx() -= 4;
  }
  const int pixels = static_cast<int>(y * height() / 100.);
  points.append(QPoint(curX, pixels >= height() ? 4 : height() - pixels));
  curX += 4;
  prevTime = now;
}

void AnomalyTcpFrame::clear() {
  whatToDraw = 0;
  update();
}

void AnomalyTcpFrame::setLimit(int _limit) {
  anomaly_limit = _limit;
  update();
}

void AnomalyTcpFrame::drawScale() {
  QPainter p;    // our painter
  p.begin(this); // start painting the widget
  p.setPen(QPen(Qt::black, 1));
  p.setFont(QFont("Arial", 7, -1, false));

  for (int i = 0; i <= 90; i += 10) {
    p.drawText(2, this->height() - i * this->height() / 100,
               QString::number(i));
  }

  p.drawText(2, 8, QString::number(100));

  p.end(); // painting done
}
