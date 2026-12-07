#ifndef ADS_ALERT_TABLE_H
#define ADS_ALERT_TABLE_H

#include "../../../Detection/domain/alert_history.h"

#include <QTableWidget>

inline AlertId alertIdAt(const QTableWidget &table, int row) {
  const auto *item = table.item(row, 0);
  return item ? item->data(Qt::UserRole).value<AlertId>() : AlertId::Invalid;
}

inline void removeAlertRow(QTableWidget &table, AlertId id) {
  for (int row = 0; row < table.rowCount(); ++row) {
    if (alertIdAt(table, row) == id) {
      table.removeRow(row);
      return;
    }
  }
}

#endif
