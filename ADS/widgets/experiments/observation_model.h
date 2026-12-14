#ifndef ADS_EXPERIMENT_OBSERVATION_MODEL_H
#define ADS_EXPERIMENT_OBSERVATION_MODEL_H

#include "score_report.h"
#include <QAbstractTableModel>
#include <QSortFilterProxyModel>
#include <memory>

namespace experiments {
class ObservationModel final : public QAbstractTableModel {
public:
  using QAbstractTableModel::QAbstractTableModel;
  void setReport(std::shared_ptr<const ScoreReport> value);
  int rowCount(const QModelIndex &parent = {}) const override;
  int columnCount(const QModelIndex &parent = {}) const override;
  QVariant data(const QModelIndex &index, int role) const override;
  QVariant headerData(int section, Qt::Orientation orientation, int role) const override;

private:
  std::shared_ptr<const ScoreReport> report;
};

class ObservationFilter final : public QSortFilterProxyModel {
public:
  using QSortFilterProxyModel::QSortFilterProxyModel;
  void setFilters(int detector, bool alerts, bool hideEof);

protected:
  bool filterAcceptsRow(int row, const QModelIndex &parent) const override;

private:
  int detector{};
  bool alerts{};
  bool hideEof{};
};
} // namespace experiments
#endif
