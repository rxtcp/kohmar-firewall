#include "device_protocol.h"

#include "../../Policy/domain/rule_commands.h"
#include <QHostAddress>
#include <QDateTime>

#include <algorithm>

namespace device {
static QJsonValue ipv4(std::optional<std::uint32_t> address, unsigned prefix) {
  return address ? QJsonValue(policy::addressWithPrefix(QHostAddress(*address).toString(), prefix))
                 : QJsonValue();
}

QJsonObject matchView(const policy::RuleMatch &match) {
  return {
      {"direction", int(match.direction)},
      {"protocol", int(match.protocol)},
      {"verdict", int(match.verdict)},
      {"enabled", match.enabled},
      {"source", ipv4(match.source, match.sourcePrefix)},
      {"destination", ipv4(match.destination, match.destinationPrefix)},
      {"source_port", match.sourcePort ? QJsonValue(int(*match.sourcePort)) : QJsonValue()},
      {"destination_port", match.destinationPort ? QJsonValue(int(*match.destinationPort)) : QJsonValue()}};
}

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
