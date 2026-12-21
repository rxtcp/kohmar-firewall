#include "codec.h"
#include "../contract.h"
#include <QJsonArray>
#include <QStringDecoder>
#include <limits>
#include <msgpack.hpp>
#include <span>
#include <stdexcept>

namespace benchmark::codec {
namespace {
using Packer = msgpack::packer<msgpack::sbuffer>;
constexpr size_t maxItems = 16;
constexpr size_t maxDepth = 4;

bool unsignedField(QStringView field) {
  return field == u"sequence" || field == u"packets" || field == u"alert_id" || field == u"version";
}

void text(Packer &writer, const QString &value) {
  const auto utf8 = value.toUtf8();
  writer.pack_str(utf8.size());
  writer.pack_str_body(utf8.constData(), utf8.size());
}

void write(Packer &writer, const QJsonValue &value, QStringView field = {}) {
  if (value.isObject()) {
    const auto object = value.toObject();
    writer.pack_map(object.size());
    for (auto entry = object.constBegin(); entry != object.constEnd(); ++entry) {
      text(writer, entry.key());
      write(writer, entry.value(), entry.key());
    }
  } else if (value.isArray()) {
    const auto array = value.toArray();
    writer.pack_array(array.size());
    for (const auto item : array)
      write(writer, item);
  } else if (value.isBool()) {
    writer.pack(value.toBool());
  } else if (value.isDouble()) {
    writer.pack_int64(value.toInteger());
  } else if (value.isString() && unsignedField(field)) {
    bool ok = false;
    const auto number = value.toString().toULongLong(&ok);
    if (!ok)
      throw std::invalid_argument("u64");
    writer.pack_uint64(number);
  } else if (value.isString() && field == u"hex") {
    const auto bytes = QByteArray::fromHex(value.toString().toLatin1());
    writer.pack_bin(bytes.size());
    writer.pack_bin_body(bytes.constData(), bytes.size());
  } else if (value.isString()) {
    text(writer, value.toString());
  } else {
    throw std::invalid_argument("messagepack_type");
  }
}

QString text(const msgpack::object &value) {
  if (value.type != msgpack::type::STR)
    throw std::invalid_argument("messagepack_string");
  QStringDecoder decoder(QStringDecoder::Utf8, QStringConverter::Flag::Stateless);
  const auto result = QString(decoder(QByteArrayView(value.via.str.ptr, value.via.str.size)));
  if (decoder.hasError())
    throw std::invalid_argument("messagepack_utf8");
  return result;
}

QJsonValue read(const msgpack::object &value, QStringView field = {}) {
  switch (value.type) {
  case msgpack::type::MAP: {
    QJsonObject result;
    for (const auto &entry : std::span(value.via.map.ptr, value.via.map.size)) {
      const auto key = text(entry.key);
      if (result.contains(key))
        throw std::invalid_argument("duplicate");
      result.insert(key, read(entry.val, key));
    }
    return result;
  }
  case msgpack::type::ARRAY: {
    QJsonArray result;
    for (const auto &entry : std::span(value.via.array.ptr, value.via.array.size))
      result.append(read(entry));
    return result;
  }
  case msgpack::type::BOOLEAN:
    return value.via.boolean;
  case msgpack::type::STR:
    return text(value);
  case msgpack::type::BIN:
    if (field != u"hex")
      throw std::invalid_argument("messagepack_binary");
    return QString::fromLatin1(QByteArrayView(value.via.bin.ptr, value.via.bin.size).toByteArray().toHex());
  case msgpack::type::NEGATIVE_INTEGER:
    return qint64(value.via.i64);
  case msgpack::type::POSITIVE_INTEGER:
    if (unsignedField(field))
      return QString::number(value.via.u64);
    if (value.via.u64 <= quint64(std::numeric_limits<qint64>::max()))
      return qint64(value.via.u64);
    break;
  default:
    break;
  }
  throw std::invalid_argument("messagepack_type");
}

QJsonObject parse(QByteArrayView frame) {
  size_t end = 0;
  try {
    const msgpack::unpack_limit bounds(maxItems, maxItems, maxFrame, maxFrame, 0, maxDepth);
    auto parsed = msgpack::unpack(frame.data(), frame.size(), end, nullptr, nullptr, bounds);
    if (end != size_t(frame.size()) || parsed.get().type != msgpack::type::MAP)
      throw std::invalid_argument("messagepack");
    return read(parsed.get()).toObject();
  } catch (const msgpack::unpack_error &) {
    throw std::invalid_argument("messagepack");
  }
}

class MessagePackCodec final : public Codec {
  QJsonObject message;
  msgpack::sbuffer buffer;

public:
  void prepare(const QJsonObject &logical) override { message = logical; }

  QByteArrayView encode(bool reuse) override {
    if (reuse)
      buffer.clear();
    else
      buffer = msgpack::sbuffer();
    Packer packer(buffer);
    write(packer, message);
    return {buffer.data(), static_cast<qsizetype>(buffer.size())};
  }

  quint64 materialize(QByteArrayView frame) const override {
    const auto checksum = parse(frame)["content_sha256"].toString();
    if (checksum.size() != 64)
      throw std::invalid_argument("checksum");
    return checksum[0].unicode();
  }

  QByteArray logical(const QByteArray &frame) const override {
    auto object = parse(frame);
    msgpack::sbuffer normalized;
    Packer packer(normalized);
    write(packer, object);
    if (QByteArrayView(normalized.data(), normalized.size()) != frame)
      throw std::invalid_argument("noncanonical_messagepack");
    return canonical(object);
  }
};
} // namespace

std::unique_ptr<Codec> makeCodec(const QString &id) {
  if (id != "K03")
    throw std::invalid_argument("codec");
  return std::make_unique<MessagePackCodec>();
}
} // namespace benchmark::codec
