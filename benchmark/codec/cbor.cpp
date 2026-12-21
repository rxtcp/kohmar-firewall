#include "codec.h"
#include "../contract.h"
#include <QCborStreamReader>
#include <QCborStreamWriter>
#include <QJsonArray>
#include <algorithm>
#include <limits>
#include <stdexcept>

namespace benchmark::codec {
namespace {
constexpr qsizetype maxItems = 16;
constexpr int maxDepth = 4;

bool unsignedField(QStringView field) {
  return field == u"sequence" || field == u"packets" || field == u"alert_id" || field == u"version" ||
         field == u"expected_version";
}

void write(QCborStreamWriter &writer, const QJsonValue &value, QStringView field = {}) {
  if (value.isObject()) {
    const auto object = value.toObject();
    auto keys = object.keys();
    std::ranges::sort(keys, [](const auto &left, const auto &right) {
      const auto a = left.toUtf8(), b = right.toUtf8();
      return a.size() == b.size() ? a < b : a.size() < b.size();
    });
    writer.startMap(keys.size());
    for (const auto &key : keys) {
      writer.append(key);
      write(writer, object.value(key), key);
    }
    if (!writer.endMap())
      throw std::invalid_argument("cbor_map");
  } else if (value.isArray()) {
    const auto array = value.toArray();
    writer.startArray(array.size());
    for (const auto item : array)
      write(writer, item);
    if (!writer.endArray())
      throw std::invalid_argument("cbor_array");
  } else if (value.isBool()) {
    writer.append(value.toBool());
  } else if (value.isDouble()) {
    writer.append(value.toInteger());
  } else if (value.isString() && unsignedField(field)) {
    bool ok = false;
    const auto number = value.toString().toULongLong(&ok);
    if (!ok)
      throw std::invalid_argument("u64");
    writer.append(number);
  } else if (value.isString() && field == u"hex") {
    writer.append(QByteArray::fromHex(value.toString().toLatin1()));
  } else if (value.isString()) {
    writer.append(value.toString());
  } else {
    throw std::invalid_argument("cbor_type");
  }
}

void checkLength(QCborStreamReader &reader, qsizetype max) {
  if (!reader.isLengthKnown() || reader.length() > quint64(max))
    throw std::invalid_argument("cbor_length");
}

QString text(QCborStreamReader &reader) {
  if (!reader.isValid())
    throw std::invalid_argument("cbor");
  if (!reader.isString())
    throw std::invalid_argument("cbor_string");
  checkLength(reader, maxFrame);
  QString value;
  if (!reader.readAndAppendToString(value))
    throw std::invalid_argument("cbor");
  return value;
}

QJsonValue read(QCborStreamReader &reader, int depth, QStringView field = {}) {
  if (!reader.isValid())
    throw std::invalid_argument("cbor");
  if (depth > maxDepth)
    throw std::invalid_argument("cbor_depth");
  if (reader.isContainer()) {
    checkLength(reader, maxItems);
    const auto size = reader.length();
    const auto map = reader.isMap();
    if (!reader.enterContainer())
      throw std::invalid_argument("cbor");
    QJsonObject object;
    QJsonArray array;
    for (quint64 index = 0; index < size; ++index) {
      if (map) {
        const auto key = text(reader);
        if (object.contains(key))
          throw std::invalid_argument("duplicate");
        object.insert(key, read(reader, depth + 1, key));
      } else {
        array.append(read(reader, depth + 1));
      }
    }
    if (reader.hasNext() || !reader.leaveContainer())
      throw std::invalid_argument("cbor");
    return map ? QJsonValue(object) : QJsonValue(array);
  }
  if (reader.isString())
    return text(reader);
  if (reader.isByteArray() && field == u"hex") {
    checkLength(reader, maxFrame);
    QByteArray bytes;
    if (!reader.readAndAppendToByteArray(bytes))
      throw std::invalid_argument("cbor");
    return QString::fromLatin1(bytes.toHex());
  }
  QJsonValue result;
  if (reader.isBool()) {
    result = reader.toBool();
  } else if (reader.isUnsignedInteger()) {
    const auto value = reader.toUnsignedInteger();
    if (unsignedField(field))
      result = QString::number(value);
    else if (value <= quint64(std::numeric_limits<qint64>::max()))
      result = qint64(value);
    else
      throw std::invalid_argument("cbor_integer");
  } else if (reader.isNegativeInteger()) {
    const auto magnitude = quint64(reader.toNegativeInteger());
    if (magnitude == 0 || magnitude > quint64(1) << 63)
      throw std::invalid_argument("cbor_integer");
    result = -qint64(magnitude - 1) - 1;
  } else {
    throw std::invalid_argument("cbor_type");
  }
  if (!reader.next())
    throw std::invalid_argument("cbor");
  return result;
}

QJsonObject parse(QByteArrayView frame) {
  QCborStreamReader reader(frame.data(), frame.size());
  if (!reader.isMap())
    throw std::invalid_argument("cbor");
  const auto object = read(reader, 1).toObject();
  if (reader.currentOffset() != frame.size() || reader.lastError() != QCborError::NoError)
    throw std::invalid_argument("cbor");
  return object;
}

class CborCodec final : public Codec {
  QJsonObject message;
  QByteArray buffer;

public:
  void prepare(const QJsonObject &logical) override { message = logical; }

  QByteArrayView encode(bool reuse) override {
    if (reuse)
      buffer.resize(0);
    else
      buffer = QByteArray();
    QCborStreamWriter writer(&buffer);
    write(writer, message);
    return buffer;
  }

  quint64 materialize(QByteArrayView frame) const override {
    const auto checksum = parse(frame)["content_sha256"].toString();
    if (checksum.size() != 64)
      throw std::invalid_argument("checksum");
    return checksum[0].unicode();
  }

  QByteArray logical(const QByteArray &frame) const override {
    const auto object = parse(frame);
    QByteArray normalized;
    QCborStreamWriter writer(&normalized);
    write(writer, object);
    if (normalized != frame)
      throw std::invalid_argument("noncanonical_cbor");
    return canonical(object);
  }
};
} // namespace

std::unique_ptr<Codec> makeCodec(const QString &id) {
  if (id != "K04")
    throw std::invalid_argument("codec");
  return std::make_unique<CborCodec>();
}
} // namespace benchmark::codec
