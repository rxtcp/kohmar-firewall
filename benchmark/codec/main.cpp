#include "codec.h"
#include "../contract.h"
#include <QCoreApplication>
#include <QFile>
#include <QJsonDocument>
#include <iostream>
#include <stdexcept>

namespace {
using namespace benchmark;

QByteArray readFile(const QString &name) {
  QFile in(name);
  if (!in.open(QIODevice::ReadOnly))
    throw std::invalid_argument("input");
  auto data = in.read(codec::maxFrame + 1);
  if (in.error() != QFileDevice::NoError || data.isEmpty() || !in.atEnd() || data.size() > codec::maxFrame)
    throw std::invalid_argument("frame_size");
  return data;
}

QJsonObject checked(const Contract &contract, const QByteArray &data) {
  auto logical = contract.read("message", data);
  if (!logical)
    throw std::invalid_argument(logical.error().section(' ', 0, 0).toStdString());
  const auto corpus = logical->value("corpus").toString();
  if (corpus != "empty" && corpus != "bytes" && logical->value("payload_bytes").toInt() < 128)
    throw std::invalid_argument("payload_size");
  return *logical;
}

void probe(codec::Codec &encoder) {
  if (!encoder.supportsInspection())
    return;
  const auto first = message(42, 0, 0, "alert", 256);
  const auto second = message(42, 0, 1, "bytes", 4096);
  encoder.prepare(first);
  const auto owned = encoder.encode(false).toByteArray();
  encoder.prepare(second);
  const auto current = encoder.encode(true).toByteArray();
  if (encoder.logical(owned) != canonical(first) || encoder.logical(current) != canonical(second))
    throw std::invalid_argument("buffer_lifetime");
}

QByteArray execute(const QString &id, const QString &action) {
  auto encoder = codec::makeCodec(id);
  const Contract contract(readFile("schema.json"));
  const auto data = readFile("input.bin");
  if (action == "channel-send" || action == "channel-receive")
    return codec::exchange(*encoder, action == "channel-send", data,
                           checked(contract, readFile("source.json")),
                           QJsonDocument::fromJson(readFile("channel.json")).object());
  if (action == "encode") {
    encoder->prepare(checked(contract, data));
    return encoder->encode(false).toByteArray();
  }
  // Reject invalid ranges, duplicates and nested input before invoking a library's DOM traversal.
  if (id == "K01")
    checked(contract, data);
  const auto logical = checked(contract, encoder->logical(data));
  if (action == "decode")
    return canonical(logical);
  if (action != "measure" || logical != checked(contract, readFile("source.json")))
    throw std::invalid_argument("input_mismatch");
  encoder->prepare(logical);
  return codec::measure(*encoder, id, data, logical);
}
} // namespace

int main(int argc, char **argv) {
  QCoreApplication app(argc, argv);
  if (argc != 3)
    return 2;
  try {
    if (QByteArrayView(argv[2]) == "probe") {
      probe(*benchmark::codec::makeCodec(QString::fromLatin1(argv[1])));
      return 0;
    }
    const QByteArrayView action(argv[2]);
    if (action != "channel-send" && action != "channel-receive")
      std::cout << "ready" << std::endl;
    const auto result = execute(QString::fromLatin1(argv[1]), QString::fromLatin1(argv[2]));
    QFile output("output.bin");
    if (result.isEmpty() || result.size() > benchmark::codec::maxFrame ||
        !output.open(QIODevice::WriteOnly | QIODevice::NewOnly) || output.write(result) != result.size() ||
        !output.flush())
      return 3;
    return 0;
  } catch (const std::invalid_argument &error) {
    std::cerr << error.what() << '\n';
    return 2;
  }
}
