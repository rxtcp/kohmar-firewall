#include "contract.h"
#include <QJsonArray>
#include <algorithm>
#include <stdexcept>

namespace benchmark {
int offeredRate(const QJsonObject &workload) {
  const auto nominal = workload["rate_per_second"].toArray().first().toInt();
  return workload["rate_basis"] == "per_device" ? nominal * workload["devices"].toArray().first().toInt()
                                                : nominal;
}

qint64 scheduledNs(qint64 index, qint64 count, int rate, const QString &scenario, quint64 seed, int repeat) {
  if (scenario == "S04") {
    const auto start = index * 1000000000LL / rate;
    const auto end = (index + 1) * 1000000000LL / rate;
    return start + qint64(word(seed, repeat, index) % quint64(end - start));
  }
  if (scenario != "S03" && scenario != "S06")
    return index * 1000000000LL / rate;
  const auto baseline = std::min(index, count / 4);
  const auto burst = std::min(index - baseline, count / 2);
  const auto recovery = index - baseline - burst;
  return (4 * baseline + burst + 2 * recovery) * 1000000000LL / (2 * rate);
}

quint64 word(quint64 seed, int repeat, quint64 index) {
  // SplitMix64 with disjoint 2^48-word blocks for successive repetitions.
  auto z = seed + (index + 1 + (quint64(repeat) << 48)) * 0x9e3779b97f4a7c15ULL;
  z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
  z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
  return z ^ (z >> 31);
}

QJsonObject message(quint64 seed, int repeat, int index, const QString &corpus, int size,
                    const QString &scenario, int devices) {
  if (index < 0 || repeat < 0 || repeat > 9999 || size < 0 || size > 65536 || devices < 1)
    throw std::invalid_argument("Invalid input dimensions");
  const auto number = word(seed, repeat, index);
  const auto source = QString::number(index % devices + 1);
  const auto sequence = QString::number(index / devices + 1);
  const auto key = source + '-' + sequence;
  QJsonObject body;
  if (corpus == "empty") {
    if (size != 0)
      throw std::invalid_argument("Expected empty payload");
  } else if (corpus == "bytes") {
    QByteArray bytes(size, Qt::Uninitialized);
    for (int i = 0; i < size; ++i)
      bytes[i] = static_cast<char>(number + i);
    body.insert("hex", QString::fromLatin1(bytes.toHex()));
  } else {
    if (corpus == "snapshot")
      body = {{"packets", QString::number(number)}, {"capture_active", true}, {"cpu_milli_pct", 0}};
    else if (corpus == "alert")
      body = {{"alert_id", QString::number(number)},
              {"detector", "pst"},
              {"score_milli", int(number % 100001)},
              {"label", "Тревога"},
              {"rule_id", -1}};
    else if (corpus == "command")
      body = {{"command_id", key}, {"type", "policy_sync"}};
    else if (corpus == "command_result")
      body = {{"command_id", key}, {"status", "applied"}};
    else if (corpus == "policy")
      body = {{"version", QString::number(number)}, {"rule_id", 1}, {"priority", 0}, {"enabled", false}};
    else if (corpus == "som") {
      QJsonArray weights;
      for (int i = 0; i < 8; ++i)
        weights.append(int((number >> (8 * i)) & 255) - 128);
      body = {{"row", 0}, {"column", 1}, {"weights_milli", weights}};
    } else
      throw std::invalid_argument("Unknown corpus");
    if (scenario == "S05" && corpus == "command") {
      const auto step = index % 8;
      const auto cycle = index / 8;
      constexpr const char *actions[]{"create", "create", "edit",           "reorder",
                                      "edit",   "delete", "model_snapshot", "model_cell"};
      constexpr int versions[]{0, 1, 2, 3, 0, 4, 5, 5};
      constexpr int priorities[]{100, 200, 150, 50, 300, 0, 0, 0};
      body.insert("policy_action", actions[step]);
      body.insert("expected_version", QString::number(cycle * 5 + versions[step]));
      body.insert("rule_id", step >= 6 ? step - 6 : cycle * 2 + (step == 1 || step == 3 ? 2 : 1));
      body.insert("priority", priorities[step]);
    }
    body.insert("pad", "");
    auto padding = size - canonical(body).size();
    if (padding < 0)
      throw std::invalid_argument("Payload too small");
    body.insert("pad", QString(padding, 'x'));
  }
  QJsonObject result{{"schema_version", 1},   {"corpus", corpus},     {"source_id", source},
                     {"stream_id", "main"},   {"sequence", sequence}, {"correlation_id", key},
                     {"payload_bytes", size}, {"actual_bytes", size}, {"body", body}};
  result.insert("content_sha256", digest(result));
  return result;
}
} // namespace benchmark
