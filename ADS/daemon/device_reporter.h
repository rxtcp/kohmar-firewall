#ifndef ADS_DEVICE_REPORTER_H
#define ADS_DEVICE_REPORTER_H

#include "device_protocol.h"

#include <QElapsedTimer>
#include <QObject>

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
  QJsonValue filter;
  QElapsedTimer scoresClock;
  QJsonArray scoreSamples;
  qint64 nextPstSample = 0;
  qint64 nextSomSample = 0;
};
} // namespace device
#endif
