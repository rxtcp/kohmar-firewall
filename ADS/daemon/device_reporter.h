#ifndef ADS_DEVICE_REPORTER_H
#define ADS_DEVICE_REPORTER_H

#include "device_protocol.h"
#include "device_metrics.h"

#include <QElapsedTimer>
#include <QObject>
#include <QHash>

class AdsApplication;

namespace device {
class Reporter final : public QObject {
public:
  explicit Reporter(AdsApplication &application);
  QJsonObject snapshot() const;
  Events &queue() { return events; }

private:
  AdsApplication &application;
  Events events;
  mutable Metrics metrics;
  quint64 alertCount = 0;
  QHash<int, qint64> firstSeen;
  QJsonValue filter;
  QElapsedTimer scoresClock;
  QJsonArray scoreSamples;
  qint64 nextPstSample = 0;
  qint64 nextSomSample = 0;
};
} // namespace device
#endif
