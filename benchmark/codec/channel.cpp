#include "codec.h"
#include "../contract.h"
#include <QJsonArray>
#include <QtEndian>
#include <array>
#include <chrono>
#include <iostream>
#include <span>
#include <vector>

namespace benchmark::codec {
namespace {
using Clock = std::chrono::steady_clock;

void read(std::span<char> bytes) {
  if (!std::cin.read(bytes.data(), bytes.size()))
    throw std::invalid_argument("channel_closed");
}

void write(QByteArrayView bytes) {
  if (!std::cout.write(bytes.data(), bytes.size()))
    throw std::invalid_argument("channel_closed");
}

void flush() {
  if (!std::cout.flush())
    throw std::invalid_argument("channel_closed");
}

qint64 duration(Clock::time_point begin, Clock::time_point end) {
  return std::chrono::duration_cast<std::chrono::nanoseconds>(end - begin).count();
}

struct Sample {
  int sequence;
  qint64 encode;
  qint64 transfer;
};

QJsonArray send(Codec &codec, QByteArrayView expected, int warmup, int count, bool encodeInside) {
  std::vector<Sample> samples;
  samples.reserve(count);
  for (int sequence = 1; sequence <= warmup + count; ++sequence) {
    const auto start = Clock::now();
    const auto data = encodeInside ? codec.encode(true) : expected;
    const auto encoded = encodeInside ? Clock::now() : start;
    if (data.size() != expected.size())
      throw std::invalid_argument("channel_length");
    std::array<char, 8> header;
    qToLittleEndian<uint32_t>(sequence, header.data());
    qToLittleEndian<uint32_t>(data.size(), header.data() + 4);
    write({header.data(), header.size()});
    write(data);
    flush();
    std::array<char, 4> answer;
    read(answer);
    const auto delivered = Clock::now();
    if (qFromLittleEndian<uint32_t>(answer.data()) != uint32_t(sequence))
      throw std::invalid_argument("channel_sequence");
    if (sequence > warmup)
      samples.push_back({sequence, duration(start, encoded), duration(encoded, delivered)});
  }
  QJsonArray rows;
  for (const auto &sample : samples)
    rows.append(QJsonObject{{"sequence", sample.sequence},
                            {"encode_ns", QString::number(sample.encode)},
                            {"transfer_ns", QString::number(sample.transfer)},
                            {"total_ns", QString::number(sample.encode + sample.transfer)}});
  return rows;
}

void receive(QByteArrayView expected, int count) {
  QByteArray buffer(expected.size(), Qt::Uninitialized);
  for (int sequence = 1; sequence <= count; ++sequence) {
    std::array<char, 8> header;
    read(header);
    if (qFromLittleEndian<uint32_t>(header.data()) != uint32_t(sequence))
      throw std::invalid_argument("channel_sequence");
    if (qFromLittleEndian<uint32_t>(header.data() + 4) != expected.size())
      throw std::invalid_argument("channel_length");
    read(std::span(buffer.data(), size_t(buffer.size())));
    if (expected != buffer)
      throw std::invalid_argument("channel_payload");
    write({header.data(), 4});
    flush();
  }
}
} // namespace

QByteArray exchange(Codec &codec, bool sender, const QByteArray &peer, const QJsonObject &logical,
                    const QJsonObject &settings) {
  const auto mode = settings["mode"].toString();
  const auto warmup = settings["warmup"].toInt(-1);
  const auto count = settings["count"].toInt(-1);
  if (settings.size() != 3 || (mode != "prepared" && mode != "inline") || warmup < 0 || warmup > 64 ||
      count < 1 || count > 1000)
    throw std::invalid_argument("channel_settings");
  if (codec.logical(peer) != canonical(logical))
    throw std::invalid_argument("channel_payload");
  std::cin.tie(nullptr);
  QJsonObject report{{"mode", mode}, {"warmup", warmup}, {"count", count}, {"bytes", peer.size()}};
  if (sender) {
    codec.prepare(logical);
    if (codec.encode(false) != peer)
      throw std::invalid_argument("channel_payload");
    report.insert("samples", send(codec, peer, warmup, count, mode == "inline"));
  } else {
    receive(peer, warmup + count);
    report.insert("delivered", warmup + count);
  }
  return canonical(report);
}
} // namespace benchmark::codec
