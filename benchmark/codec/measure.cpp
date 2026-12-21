#include "codec.h"
#include "../contract.h"
#include <QJsonDocument>
#include <algorithm>
#include <array>
#include <chrono>
#include <iostream>
#include <span>
#include <stdexcept>
#include <vector>

namespace benchmark::codec {
namespace {
using Clock = std::chrono::steady_clock;
enum class Operation { Loop, Encode, Reuse, Decode, Validate, ReadFields };
constexpr std::array names{"loop", "encode", "encode_reuse", "decode", "validate", "read_fields"};
constexpr std::array supported{Operation::Loop,   Operation::Encode,   Operation::Reuse,
                               Operation::Decode, Operation::Validate, Operation::ReadFields};

quint64 token(QByteArrayView data) {
  if (data.empty())
    throw std::invalid_argument("empty");
  return data.size() + static_cast<unsigned char>(data.front()) +
         static_cast<unsigned char>(data[data.size() / 2]) + static_cast<unsigned char>(data.back());
}

struct Batch {
  Operation op;
  int count;
  qint64 elapsed;
  quint64 check;
};

Batch sample(Codec &codec, Operation op, const QByteArray &peer, int count) {
  quint64 check = 0;
  const auto start = Clock::now();
  for (int i = 0; i < count; ++i) {
    quint64 value = 0;
    switch (op) {
    case Operation::Loop:
      value = token(peer);
      break;
    case Operation::Encode:
    case Operation::Reuse:
      value = token(codec.encode(op == Operation::Reuse));
      break;
    case Operation::Decode:
      value = codec.materialize(peer);
      break;
    case Operation::Validate:
      codec.validate(peer);
      value = peer.size();
      break;
    case Operation::ReadFields:
      value = codec.readFields(peer);
      break;
    }
    check = check * 31 + value;
  }
  const auto elapsed = std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - start).count();
  return {op, count, elapsed, check};
}

QByteArray serialize(const std::vector<Batch> &samples, const QString &id, int bytes) {
  QByteArray output;
  for (const auto &row : samples) {
    const QJsonObject record{{"codec", id},
                             {"language", "cpp"},
                             {"operation", names[static_cast<int>(row.op)]},
                             {"phase", row.count == 1 ? "cold" : "warm"},
                             {"encoded_bytes", bytes},
                             {"objects", row.count},
                             {"elapsed_ns", QString::number(row.elapsed)},
                             {"allocated_bytes", QJsonValue::Null},
                             {"check", QString::number(row.check)}};
    output += QJsonDocument(record).toJson(QJsonDocument::Compact) + '\n';
  }
  return output;
}
} // namespace

QByteArray measure(Codec &codec, const QString &id, const QByteArray &peer, const QJsonObject &expected) {
  const int count = std::clamp(524288 / static_cast<int>(peer.size()), 8, 1024);
  const auto operations = std::span(supported).first(codec.supportsInspection() ? supported.size() : 4);
  std::vector<Batch> samples;
  samples.reserve(operations.size() * 10);
  for (auto op : operations)
    samples.push_back(sample(codec, op, peer, 1));
  const auto own = codec.encode(false).toByteArray();
  if (own != codec.encode(true) || codec.logical(own) != canonical(expected))
    throw std::invalid_argument("roundtrip");
  const auto start = Clock::now();
  do {
    for (auto op : operations) {
      auto batch = sample(codec, op, peer, count);
      if (batch.elapsed < 0)
        throw std::invalid_argument("clock");
    }
  } while (Clock::now() - start < std::chrono::seconds(1));
  std::cout << "measuring" << std::endl;
  for (size_t round = 0; round < 9; ++round) {
    for (size_t offset = 0; offset < operations.size(); ++offset) {
      auto op = operations[(round + offset) % operations.size()];
      samples.push_back(sample(codec, op, peer, count));
    }
  }
  // Compute expected checks outside the timed interval, using independently validated bytes.
  for (const auto &batch : samples) {
    quint64 value = token(batch.op == Operation::Loop ? peer : own);
    if (batch.op == Operation::Decode)
      value = expected["content_sha256"].toString().at(0).unicode();
    else if (batch.op == Operation::Validate)
      value = peer.size();
    else if (batch.op == Operation::ReadFields)
      value = expected["sequence"].toString().toULongLong() ^
              (quint64(expected["payload_bytes"].toInteger()) << 32) ^
              quint64(expected["actual_bytes"].toInteger());
    quint64 checksum = 0;
    for (int i = 0; i < batch.count; ++i)
      checksum = checksum * 31 + value;
    if (checksum != batch.check || batch.elapsed < 0)
      throw std::invalid_argument("checksum");
  }
  return serialize(samples, id, static_cast<int>(own.size()));
}
} // namespace benchmark::codec
