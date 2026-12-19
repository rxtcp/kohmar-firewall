#ifndef ADS_DEVICE_PROTOCOL_H
#define ADS_DEVICE_PROTOCOL_H

#include <QJsonArray>
#include <QJsonObject>
#include <QString>

#include <deque>

namespace policy {
struct RuleMatch;
}
namespace device {
QJsonObject matchView(const policy::RuleMatch &match);
inline constexpr int protocolVersion = 1;
inline constexpr int maxBodyBytes = 1024 * 1024;
inline constexpr int maxEvents = 512;
inline constexpr int maxBatch = 64;

QString now();

class Events {
public:
  void append(QString type, QJsonObject data);
  QJsonArray batch() const;
  void acknowledge(const QString &sequence);
  QString droppedCount() const { return QString::number(dropped); }

private:
  std::deque<QJsonObject> events;
  quint64 next = 1;
  quint64 dropped = 0;
};

QJsonObject exchange(const QString &id, const QString &boot, QJsonObject snapshot, const QJsonArray &events,
                     const QJsonArray &capabilities, const QJsonArray &results = {});
} // namespace device

#endif
