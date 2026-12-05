#ifndef ADS_ALERT_HISTORY_H
#define ADS_ALERT_HISTORY_H

#include "../Common/structs.h"

#include <QTime>
#include <map>
#include <optional>

enum class AlertId : quint64 { Invalid = 0 };
Q_DECLARE_METATYPE(AlertId)

class AlertHistory {
public:
  static constexpr int limit = 512;

  template <typename Result> struct Alert {
    Result result;
    QTime time;
    bool correctionSaved = false;
  };

  struct AddedAlert {
    AlertId id;
    std::optional<AlertId> evicted;
  };

  AddedAlert add(const AnomalyNodeTCP &result);
  AddedAlert add(const AnomalyNodeFlow &result);
  const Alert<AnomalyNodeTCP> *tcp(AlertId id) const;
  const Alert<AnomalyNodeFlow> *flow(AlertId id) const;
  void markCorrectionSaved(AlertId id);
  void remove(AlertId id);

private:
  template <typename Result> using Entries = std::map<AlertId, Alert<Result>>;
  template <typename Result> AddedAlert add(Entries<Result> &entries, const Result &result);

  quint64 nextId = 1;
  Entries<AnomalyNodeTCP> tcpAlerts;
  Entries<AnomalyNodeFlow> flowAlerts;
};

#endif
