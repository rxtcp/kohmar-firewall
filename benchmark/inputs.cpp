#include "contract.h"
#include <QJsonArray>
#include <stdexcept>

namespace benchmark {
quint64 word(quint64 seed, int repeat, quint64 index) {
  // SplitMix64 with disjoint 2^48-word blocks for successive repetitions.
  auto z = seed + (index + 1 + (quint64(repeat) << 48)) * 0x9e3779b97f4a7c15ULL;
  z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
  z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
  return z ^ (z >> 31);
}

QJsonObject message(quint64 seed, int repeat, int index, const QString &corpus, int size) {
  if (index < 0 || repeat < 0 || repeat > 9999 || size < 0 || size > 65536)
    throw std::invalid_argument("Invalid input dimensions");
  const auto number = word(seed, repeat, index);
  const auto key = "1-" + QString::number(index + 1LL);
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
    body.insert("pad", "");
    auto padding = size - canonical(body).size();
    if (padding < 0)
      throw std::invalid_argument("Payload too small");
    body.insert("pad", QString(padding, 'x'));
  }
  QJsonObject result{{"schema_version", 1},
                     {"corpus", corpus},
                     {"source_id", "1"},
                     {"stream_id", "main"},
                     {"sequence", QString::number(index + 1LL)},
                     {"correlation_id", key},
                     {"payload_bytes", size},
                     {"actual_bytes", size},
                     {"body", body}};
  result.insert("content_sha256", digest(result));
  return result;
}
} // namespace benchmark
