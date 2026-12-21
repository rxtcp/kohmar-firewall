#include "device_wire.h"
#include "device_exchange.pb.h"
#include "device_protocol.h"

#include <QJsonArray>
#include <cmath>
#include <limits>

namespace device {
namespace {
namespace wire = ::kohmar::device::v1;
constexpr int maxDepth = 32;

bool writeObject(const QJsonObject &source, wire::ExchangeObject &target, int depth);
std::optional<QJsonObject> readObject(const wire::ExchangeObject &source, int depth);

bool writeValue(const QJsonValue &source, wire::ExchangeValue &target, int depth) {
  if (depth > maxDepth)
    return false;
  switch (source.type()) {
  case QJsonValue::Null:
    target.set_nil(wire::EXCHANGE_NULL);
    return true;
  case QJsonValue::Bool:
    target.set_boolean(source.toBool());
    return true;
  case QJsonValue::Double: {
    constexpr auto missing = std::numeric_limits<qint64>::min();
    const auto exact = source.toInteger(missing);
    if (exact != missing || source.toInteger(0) == missing)
      target.set_integer(exact);
    else if (std::isfinite(source.toDouble()))
      target.set_decimal(source.toDouble());
    else
      return false;
    return true;
  }
  case QJsonValue::String:
    target.set_text(source.toString().toStdString());
    return true;
  case QJsonValue::Object:
    return writeObject(source.toObject(), *target.mutable_object(), depth);
  case QJsonValue::Array: {
    auto *array = target.mutable_array();
    const auto values = source.toArray();
    for (const auto &value : values)
      if (!writeValue(value, *array->add_items(), depth + 1))
        return false;
    return true;
  }
  case QJsonValue::Undefined:
    return false;
  }
  return false;
}

bool writeObject(const QJsonObject &source, wire::ExchangeObject &target, int depth) {
  for (auto item = source.constBegin(); item != source.constEnd(); ++item) {
    auto *field = target.add_fields();
    field->set_key(item.key().toStdString());
    if (!writeValue(item.value(), *field->mutable_value(), depth + 1))
      return false;
  }
  return true;
}

std::optional<QJsonValue> readValue(const wire::ExchangeValue &source, int depth) {
  if (depth > maxDepth)
    return std::nullopt;
  switch (source.kind_case()) {
  case wire::ExchangeValue::kNil:
    if (source.nil() == wire::EXCHANGE_NULL)
      return QJsonValue(QJsonValue::Null);
    return std::nullopt;
  case wire::ExchangeValue::kBoolean:
    return QJsonValue(source.boolean());
  case wire::ExchangeValue::kInteger:
    return QJsonValue(static_cast<qint64>(source.integer()));
  case wire::ExchangeValue::kDecimal:
    if (std::isfinite(source.decimal()))
      return QJsonValue(source.decimal());
    return std::nullopt;
  case wire::ExchangeValue::kText:
    return QJsonValue(QString::fromStdString(source.text()));
  case wire::ExchangeValue::kObject: {
    const auto object = readObject(source.object(), depth);
    if (object)
      return QJsonValue(*object);
    return std::nullopt;
  }
  case wire::ExchangeValue::kArray: {
    QJsonArray array;
    for (const auto &item : source.array().items()) {
      const auto value = readValue(item, depth + 1);
      if (!value)
        return std::nullopt;
      array.append(*value);
    }
    return QJsonValue(array);
  }
  case wire::ExchangeValue::KIND_NOT_SET:
    return std::nullopt;
  }
  return std::nullopt;
}

std::optional<QJsonObject> readObject(const wire::ExchangeObject &source, int depth) {
  QJsonObject object;
  for (const auto &field : source.fields()) {
    const auto key = QString::fromStdString(field.key());
    const auto value = readValue(field.value(), depth + 1);
    if (!value || object.contains(key))
      return std::nullopt;
    object.insert(key, *value);
  }
  return object;
}
} // namespace

QByteArray encodeProtobuf(const QJsonObject &frame) {
  wire::ExchangeDocument document;
  if (!writeObject(frame, *document.mutable_frame(), 0) || document.ByteSizeLong() > maxBodyBytes)
    return {};
  return QByteArray::fromStdString(document.SerializeAsString());
}

QJsonObject decodeProtobuf(const QByteArray &frame) {
  wire::ExchangeDocument document;
  if (frame.isEmpty() || frame.size() > maxBodyBytes ||
      !document.ParseFromArray(frame.constData(), static_cast<int>(frame.size())) || !document.has_frame())
    return {};
  return readObject(document.frame(), 0).value_or(QJsonObject{});
}
} // namespace device
