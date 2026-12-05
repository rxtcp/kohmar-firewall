#include "alert_history.h"

template <typename Result>
AlertHistory::AddedAlert AlertHistory::add(Entries<Result> &entries, const Result &result) {
  AddedAlert added{static_cast<AlertId>(nextId++), std::nullopt};
  if (entries.size() >= limit) {
    added.evicted = entries.begin()->first;
    entries.erase(entries.begin());
  }
  entries.emplace(added.id, Alert<Result>{result, QTime::currentTime()});
  return added;
}

AlertHistory::AddedAlert AlertHistory::add(const AnomalyNodeTCP &result) { return add(tcpAlerts, result); }

AlertHistory::AddedAlert AlertHistory::add(const AnomalyNodeFlow &result) { return add(flowAlerts, result); }

const AlertHistory::Alert<AnomalyNodeTCP> *AlertHistory::tcp(AlertId id) const {
  const auto found = tcpAlerts.find(id);
  return found == tcpAlerts.end() ? nullptr : &found->second;
}

const AlertHistory::Alert<AnomalyNodeFlow> *AlertHistory::flow(AlertId id) const {
  const auto found = flowAlerts.find(id);
  return found == flowAlerts.end() ? nullptr : &found->second;
}

void AlertHistory::markCorrectionSaved(AlertId id) {
  if (const auto found = tcpAlerts.find(id); found != tcpAlerts.end())
    found->second.correctionSaved = true;
  else if (const auto flow = flowAlerts.find(id); flow != flowAlerts.end())
    flow->second.correctionSaved = true;
}

void AlertHistory::remove(AlertId id) {
  if (!tcpAlerts.erase(id))
    flowAlerts.erase(id);
}
