#include "device_protocol.h"

#include <QDateTime>

#include <algorithm>

namespace device {
QString now() { return QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs); }

void Events::append(QString type, QJsonObject data) {
  if (events.size() == maxEvents) {
    ++dropped;
    return;
  }
  data.insert("type", type);
  data.insert("observed_at", now());
  data.insert("sequence", QString::number(next++));
  events.push_back(std::move(data));
}

QJsonArray Events::batch() const {
  QJsonArray result;
  const auto size = std::min<std::size_t>(events.size(), maxBatch);
  for (std::size_t index = 0; index < size; ++index)
    result.append(events[index]);
  return result;
}

void Events::acknowledge(const QString &sequence) {
  bool valid = false;
  const auto last = sequence.toULongLong(&valid);
  if (!valid)
    return;
  while (!events.empty() && events.front().value("sequence").toString().toULongLong() <= last)
    events.pop_front();
}

QJsonObject exchange(const QString &id, const QString &boot, QJsonObject snapshot, const QJsonArray &events,
                     const QJsonArray &capabilities, const QJsonArray &results) {
  return {{"version", protocolVersion},   {"device_id", id},      {"boot_id", boot},  {"observed_at", now()},
          {"capabilities", capabilities}, {"snapshot", snapshot}, {"events", events}, {"results", results}};
}
} // namespace device
