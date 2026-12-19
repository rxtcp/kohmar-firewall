#include "device_metrics.h"

#include <QFile>
#include <algorithm>
#include <bitset>

namespace device {
namespace {
constexpr std::array counters{"in_packets", "out_packets", "in_bytes", "out_bytes", "allowed", "blocked"};
constexpr std::array rates{"in_pps", "out_pps", "in_bps", "out_bps", "allowed_pps", "blocked_pps"};
QByteArray readStats(const QString &path) {
  QFile file(path);
  return file.open(QIODevice::ReadOnly) ? file.read(16384) : QByteArray{};
}
} // namespace

std::optional<TrafficSample> TrafficSample::parse(const QByteArray &text) {
  TrafficSample result;
  std::bitset<counters.size()> found;
  for (const auto &line : text.split('\n')) {
    if (!line.startsWith("traffic_"))
      continue;
    const auto parts = line.mid(8).split(' ');
    if (parts.size() != 2)
      return {};
    const auto key = std::find(counters.begin(), counters.end(), parts.first());
    if (key == counters.end())
      continue;
    const auto i = size_t(key - counters.begin());
    bool valid = false;
    result.values[i] = parts.last().toULongLong(&valid);
    if (!valid || found.test(i))
      return {};
    found.set(i);
  }
  return found.all() ? std::optional(result) : std::nullopt;
}

QJsonObject TrafficSample::view(const std::optional<TrafficSample> &before, qint64 ms) const {
  QJsonObject result;
  bool comparable = before && ms > 0;
  for (size_t i = 0; i < values.size(); ++i) {
    result.insert(counters[i], QString::number(values[i]));
    comparable = comparable && values[i] >= before->values[i];
  }
  if (comparable) {
    for (size_t i = 0; i < values.size(); ++i) {
      const auto scale = i == 2 || i == 3 ? 8000.0 : 1000.0;
      result.insert(rates[i], double(values[i] - before->values[i]) * scale / double(ms));
    }
  }
  return result;
}

QJsonObject Metrics::sample() {
  const auto elapsed = clock.elapsed();
  const auto traffic = TrafficSample::parse(readStats("/proc/ads_drv"));
  QJsonObject result{{"uptime_seconds", elapsed / 1000}};
  if (traffic)
    result.insert("traffic", traffic->view(previous, elapsed - sampledAt));
  previous = traffic;
  sampledAt = elapsed;
  const auto cpu = readStats("/proc/stat").split('\n').first().simplified().split(' ');
  if (cpu.size() >= 9 && cpu.first() == "cpu") {
    quint64 total = 0;
    for (int i = 1; i <= 8; ++i)
      total += cpu.at(i).toULongLong();
    const auto idle = cpu.at(4).toULongLong() + cpu.at(5).toULongLong();
    if (lastTotal && total > lastTotal && idle >= lastIdle && idle - lastIdle <= total - lastTotal)
      result.insert("cpu_percent", 100.0 * (1.0 - double(idle - lastIdle) / double(total - lastTotal)));
    lastIdle = idle;
    lastTotal = total;
  }
  quint64 memory = 0;
  for (const auto &line : readStats("/proc/meminfo").split('\n')) {
    const auto parts = line.simplified().split(' ');
    if (parts.size() != 3)
      continue;
    if (parts.first() == "MemTotal:")
      memory = parts[1].toULongLong();
    if (parts.first() == "MemAvailable:" && memory && parts[1].toULongLong() <= memory) {
      result.insert("memory_total_kib", QString::number(memory));
      result.insert("memory_used_kib", QString::number(memory - parts[1].toULongLong()));
    }
  }
  return result;
}
} // namespace device
