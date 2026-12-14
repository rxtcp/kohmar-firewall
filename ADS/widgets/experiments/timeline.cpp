#include "timeline.h"

#include <QMouseEvent>
#include <QPainter>
#include <algorithm>
#include <cmath>

namespace experiments {
namespace {
constexpr int leftMargin = 72;
constexpr int rightMargin = 22;
constexpr int axisHeight = 28;
} // namespace

Timeline::Timeline(QWidget *parent) : QWidget(parent) {
  setObjectName("experimentTimeline");
  setAccessibleName(
      tr("PST and SOM capture timeline. Use the observation table to select with the keyboard."));
}

void Timeline::setReport(std::shared_ptr<const ScoreReport> value) {
  report = std::move(value);
  selected = -1;
  markers.clear();
  update();
}

void Timeline::setViewport(qint64 value, qint64 length) {
  start = value;
  span = std::max(qint64{1}, length);
  update();
}

void Timeline::setFilter(int detector, bool alerts, bool eof) {
  detectorFilter = detector;
  alertsOnly = alerts;
  hideEof = eof;
  update();
}

void Timeline::select(int row) {
  selected = row;
  update();
}

QSize Timeline::minimumSizeHint() const { return {400, 174}; }

void Timeline::paintEvent(QPaintEvent *) {
  QPainter painter(this);
  painter.fillRect(rect(), palette().base());
  painter.setPen(palette().text().color());
  markers.clear();
  if (!report)
    return;

  const int widthAvailable = std::max(1, width() - leftMargin - rightMargin);
  const int heightPerLane = (height() - axisHeight) / 2;
  const auto xAt = [&](qint64 time) {
    const auto fraction = std::clamp(double(time - start) / double(span), 0.0, 1.0);
    return leftMargin + qRound(fraction * widthAvailable);
  };
  for (int tick = 0; tick <= 4; ++tick) {
    const int x = leftMargin + widthAvailable * tick / 4;
    const auto offset = start + qint64(static_cast<long double>(span) * tick / 4);
    painter.drawLine(x, height() - axisHeight, x, height() - axisHeight + 4);
    painter.drawText(x - 58, height() - axisHeight + 5, 116, 22, Qt::AlignHCenter,
                     tr("%1 s").arg(double(offset) / 1e9, 0, 'g', 10));
  }

  for (int number = 0; number < 2; ++number) {
    const int top = number * heightPerLane + 10;
    const int bottom = (number + 1) * heightPerLane - 10;
    const auto &lane = report->lanes[number];
    painter.setPen(palette().text().color());
    painter.drawText(6, top + 8, detectorName(static_cast<Detector>(number)));
    painter.drawLine(leftMargin, bottom, leftMargin + widthAvailable, bottom);
    if (lane.rows.empty() || (detectorFilter && detectorFilter != number + 1))
      continue;

    const auto yAt = [&](double value) {
      const auto range = static_cast<long double>(lane.high) - lane.low;
      return range == 0 ? (bottom + top) / 2
                        : bottom - qRound(double((static_cast<long double>(value) - lane.low) / range) *
                                          (bottom - top));
    };
    painter.drawText(2, top + 23, QString::number(lane.high, 'g', 4));
    painter.drawText(2, bottom, QString::number(lane.low, 'g', 4));
    painter.setPen(QPen(palette().mid().color(), 1, Qt::DashLine));
    painter.drawLine(leftMargin, yAt(lane.threshold), leftMargin + widthAvailable, yAt(lane.threshold));
    const auto draw = [&](int row) {
      const auto &entry = report->rows[row];
      if ((alertsOnly && !entry.alert) || (hideEof && entry.closure == Closure::Eof))
        return;
      const int y = yAt(entry.score);
      const QPoint point(xAt(entry.closed), y);
      const auto color = entry.alert ? QColor(207, 72, 49) : palette().link().color();
      painter.setPen(QPen(color, row == selected ? 3 : 1));
      if (number == 1) {
        const int from = xAt(entry.first);
        const int to = xAt(entry.last);
        painter.drawLine(from, y + 4, std::max(from + 2, to), y + 4);
        painter.setPen(QPen(color, 1, Qt::DotLine));
        painter.drawLine(to, y + 4, point.x(), y + 4);
        painter.setPen(QPen(color, row == selected ? 3 : 1));
      }
      painter.setBrush(entry.alert ? QBrush(color) : palette().base());
      if (entry.closure == Closure::Eof)
        painter.drawRect(QRect(point - QPoint(4, 4), QSize(8, 8)));
      else if (entry.closure == Closure::Timeout)
        painter.drawPolygon(QPolygon()
                            << point + QPoint(0, -5) << point + QPoint(-5, 4) << point + QPoint(5, 4));
      else
        painter.drawEllipse(point, 3, 3);
      if (entry.alert) {
        painter.setPen(palette().text().color());
        painter.drawLine(point + QPoint(0, -8), point + QPoint(0, 8));
      }
      if (row == selected) {
        painter.setPen(QPen(palette().text().color(), 2));
        painter.setBrush(Qt::NoBrush);
        painter.drawEllipse(point, 8, 8);
      }
      markers.push_back({row, point});
    };

    // Query bins by closing time. The separate alert order retains rare alerts in dense bins.
    if (!alertsOnly && number == 1) {
      const auto next =
          std::upper_bound(lane.rows.begin(), lane.rows.end(), start + span,
                           [&](qint64 time, int row) { return time < report->rows[row].closed; });
      if (next != lane.rows.end() && report->rows[*next].first <= start + span)
        draw(*next);
    }
    const auto drawBins = [&](const std::vector<int> &rows) {
      auto current = std::lower_bound(rows.begin(), rows.end(), start,
                                      [&](int row, qint64 time) { return report->rows[row].closed < time; });
      for (int pixel = 0; pixel <= widthAvailable && current != rows.end(); pixel += 4) {
        const auto boundary = start + qint64(static_cast<long double>(span) *
                                             std::min(pixel + 4, widthAvailable) / widthAvailable);
        const auto end = std::upper_bound(current, rows.end(), boundary, [&](qint64 time, int row) {
          return time < report->rows[row].closed;
        });
        if (current != end) {
          if (hideEof && report->rows[*current].closure == Closure::Eof)
            ++current;
          if (current != end)
            draw(*current);
        }
        current = end;
      }
    };
    if (!alertsOnly)
      drawBins(lane.rows);
    drawBins(lane.alerts);
    if (selected >= 0) {
      const auto &entry = report->rows[selected];
      if (int(entry.detector()) == number && entry.closed >= start && entry.closed <= start + span)
        draw(selected);
    }
  }
}

void Timeline::mousePressEvent(QMouseEvent *event) {
  int distance = 144;
  int row = -1;
  for (const auto &marker : markers) {
    const auto delta = event->pos() - marker.point;
    const int square = QPoint::dotProduct(delta, delta);
    if (square < distance ||
        (square == distance && row >= 0 && report->rows[marker.row].alert && !report->rows[row].alert)) {
      row = marker.row;
      distance = square;
    }
  }
  if (row >= 0)
    emit activated(row);
}
} // namespace experiments
