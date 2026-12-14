#ifndef ADS_EXPERIMENT_TIMELINE_H
#define ADS_EXPERIMENT_TIMELINE_H

#include "score_report.h"

#include <QPoint>
#include <QWidget>
#include <memory>

namespace experiments {
class Timeline final : public QWidget {
  Q_OBJECT

public:
  explicit Timeline(QWidget *parent = nullptr);
  void setReport(std::shared_ptr<const ScoreReport> report);
  void setViewport(qint64 start, qint64 span);
  void setFilter(int detector, bool alerts, bool hideEof);
  void select(int row);
  QSize minimumSizeHint() const override;

signals:
  void activated(int row);

protected:
  void paintEvent(QPaintEvent *) override;
  void mousePressEvent(QMouseEvent *event) override;

private:
  struct Marker {
    int row;
    QPoint point;
  };
  std::shared_ptr<const ScoreReport> report;
  std::vector<Marker> markers;
  qint64 start{};
  qint64 span{1};
  int selected{-1};
  int detectorFilter{};
  bool alertsOnly{};
  bool hideEof{};
};
} // namespace experiments
#endif
