#ifndef ADS_DEVICE_METRICS_H
#define ADS_DEVICE_METRICS_H

#include <QElapsedTimer>
#include <QJsonObject>
#include <array>
#include <optional>

namespace device {
struct TrafficSample {
  std::array<quint64, 6> values{};
  static std::optional<TrafficSample> parse(const QByteArray &text);
  QJsonObject view(const std::optional<TrafficSample> &previous, qint64 milliseconds) const;
};

class Metrics {
public:
  Metrics() { clock.start(); }
  QJsonObject sample();

private:
  QElapsedTimer clock;
  qint64 sampledAt = 0;
  std::optional<TrafficSample> previous;
  quint64 lastTotal = 0;
  quint64 lastIdle = 0;
};
} // namespace device
#endif
