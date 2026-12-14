#include "observation_model.h"

namespace experiments {
void ObservationModel::setReport(std::shared_ptr<const ScoreReport> value) {
  beginResetModel();
  report = std::move(value);
  endResetModel();
}

int ObservationModel::rowCount(const QModelIndex &parent) const {
  return !parent.isValid() && report ? int(report->rows.size()) : 0;
}

int ObservationModel::columnCount(const QModelIndex &parent) const { return parent.isValid() ? 0 : 7; }

QVariant ObservationModel::data(const QModelIndex &cell, int role) const {
  if (!cell.isValid() || (role != Qt::DisplayRole && role != Qt::UserRole))
    return {};
  const auto &row = report->rows[cell.row()];
  switch (cell.column()) {
  case 0:
    return detectorName(row.detector());
  case 1:
    return row.id;
  case 2:
    return role == Qt::UserRole ? QVariant(row.closed)
                                : QVariant(QString::number(double(row.closed) / 1e9, 'g', 12));
  case 3:
    return role == Qt::UserRole ? QVariant(row.score) : QVariant(QString::number(row.score, 'g', 12));
  case 4:
    return role == Qt::UserRole ? QVariant(row.threshold) : QVariant(QString::number(row.threshold, 'g', 12));
  case 5:
    return role == Qt::UserRole ? QVariant(row.alert)
                                : QVariant(row.alert ? tr("Alert") : tr("Below threshold"));
  case 6:
    return role == Qt::UserRole ? QVariant(int(row.closure)) : QVariant(closureName(row.closure));
  default:
    return {};
  }
}

QVariant ObservationModel::headerData(int section, Qt::Orientation orientation, int role) const {
  if (orientation != Qt::Horizontal || role != Qt::DisplayRole)
    return {};
  return QStringList{tr("Detector"),  tr("Observation"), tr("Offset (s)"),      tr("Score"),
                     tr("Threshold"), tr("Decision"),    tr("Packet / closure")}
      .at(section);
}

void ObservationFilter::setFilters(int value, bool onlyAlerts, bool excludeEof) {
#if QT_VERSION >= QT_VERSION_CHECK(6, 10, 0)
  beginFilterChange();
#endif
  detector = value;
  alerts = onlyAlerts;
  hideEof = excludeEof;
#if QT_VERSION >= QT_VERSION_CHECK(6, 10, 0)
  endFilterChange(QSortFilterProxyModel::Direction::Rows);
#else
  invalidateFilter();
#endif
}

bool ObservationFilter::filterAcceptsRow(int row, const QModelIndex &parent) const {
  const auto field = [&](int column) { return sourceModel()->index(row, column, parent).data(Qt::UserRole); };
  return (!detector || field(0).toString() == (detector == 1 ? "PST" : "SOM")) &&
         (!alerts || field(5).toBool()) && (!hideEof || field(6).toInt() != int(Closure::Eof));
}
} // namespace experiments
