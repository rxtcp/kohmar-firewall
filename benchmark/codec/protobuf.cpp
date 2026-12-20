#include "codec.h"
#include "../contract.h"
#include "messages.pb.h"
#include <QJsonArray>
#include <stdexcept>
#include <vector>

namespace benchmark::codec {
namespace {
using Envelope = kohmar::codec::v1::Envelope;
using Field = google::protobuf::FieldDescriptor;
using Message = google::protobuf::Message;

// Convert only during preparation and verification. The measured path uses the generated class.
void populate(Message &message, const QJsonObject &source) {
  const auto *fields = message.GetDescriptor();
  const auto *access = message.GetReflection();
  for (auto it = source.constBegin(); it != source.constEnd(); ++it) {
    if (it.key() == "corpus")
      continue;
    const auto key = it.key() == "body" ? source["corpus"].toString() : it.key();
    const auto *field = fields->FindFieldByName(key.toStdString());
    if (!field)
      throw std::invalid_argument("field");
    const auto value = it.value();
    switch (field->type()) {
    case Field::TYPE_MESSAGE:
      populate(*access->MutableMessage(&message, field), value.toObject());
      break;
    case Field::TYPE_UINT64:
      access->SetUInt64(&message, field, value.toString().toULongLong());
      break;
    case Field::TYPE_UINT32:
      access->SetUInt32(&message, field, value.toInteger());
      break;
    case Field::TYPE_SINT32:
      if (field->is_repeated()) {
        for (auto item : value.toArray())
          access->AddInt32(&message, field, item.toInt());
      } else {
        access->SetInt32(&message, field, value.toInt());
      }
      break;
    case Field::TYPE_BOOL:
      access->SetBool(&message, field, value.toBool());
      break;
    case Field::TYPE_ENUM: {
      const auto *option = field->enum_type()->FindValueByName(value.toString().toUpper().toStdString());
      if (!option)
        throw std::invalid_argument("enum");
      access->SetEnum(&message, field, option);
      break;
    }
    case Field::TYPE_BYTES:
      access->SetString(&message, field, QByteArray::fromHex(value.toString().toLatin1()).toStdString());
      break;
    case Field::TYPE_STRING:
      access->SetString(&message, field, value.toString().toStdString());
      break;
    default:
      throw std::invalid_argument("type");
    }
  }
}

QJsonObject extract(const Message &message) {
  const auto *access = message.GetReflection();
  std::vector<const Field *> present;
  access->ListFields(message, &present);
  QJsonObject result;
  for (const auto *field : present) {
    const auto key = QString::fromUtf8(field->name().data(), field->name().size());
    switch (field->type()) {
    case Field::TYPE_MESSAGE:
      result["corpus"] = key;
      result["body"] = extract(access->GetMessage(message, field));
      break;
    case Field::TYPE_UINT64:
      result[key] = QString::number(access->GetUInt64(message, field));
      break;
    case Field::TYPE_UINT32:
      result[key] = static_cast<qint64>(access->GetUInt32(message, field));
      break;
    case Field::TYPE_SINT32:
      if (field->is_repeated()) {
        QJsonArray items;
        for (int i = 0; i < access->FieldSize(message, field); ++i)
          items.append(access->GetRepeatedInt32(message, field, i));
        result[key] = items;
      } else {
        result[key] = access->GetInt32(message, field);
      }
      break;
    case Field::TYPE_BOOL:
      result[key] = access->GetBool(message, field);
      break;
    case Field::TYPE_ENUM: {
      const auto name = access->GetEnum(message, field)->name();
      result[key] = QString::fromUtf8(name.data(), name.size()).toLower();
      break;
    }
    case Field::TYPE_BYTES:
      result[key] = QString::fromLatin1(QByteArray::fromStdString(access->GetString(message, field)).toHex());
      break;
    case Field::TYPE_STRING:
      result[key] = QString::fromStdString(access->GetString(message, field));
      break;
    default:
      throw std::invalid_argument("type");
    }
  }
  return result;
}

Envelope parse(QByteArrayView frame) {
  Envelope result;
  if (!result.ParseFromArray(frame.data(), static_cast<int>(frame.size())))
    throw std::invalid_argument("protobuf");
  return result;
}

class ProtoCodec final : public Codec {
  Envelope message;
  QByteArray buffer;

public:
  void prepare(const QJsonObject &logical) override {
    message.Clear();
    populate(message, logical);
  }

  QByteArrayView encode(bool reuse) override {
    const auto size = message.ByteSizeLong();
    if (size > maxFrame)
      throw std::invalid_argument("size");
    if (!reuse)
      buffer = QByteArray();
    buffer.resize(static_cast<qsizetype>(size));
    if (!message.SerializeToArray(buffer.data(), static_cast<int>(size)))
      throw std::invalid_argument("encode");
    return buffer;
  }

  quint64 materialize(QByteArrayView frame) const override {
    const auto parsed = parse(frame);
    if (parsed.content_sha256().size() != 64)
      throw std::invalid_argument("checksum");
    return static_cast<unsigned char>(parsed.content_sha256().front());
  }

  QByteArray logical(const QByteArray &frame) const override {
    const auto result = extract(parse(frame));
    // v1 accepts only the writer's canonical wire form, including presence and minimal varints.
    Envelope normalized;
    populate(normalized, result);
    if (normalized.SerializeAsString() != frame.toStdString())
      throw std::invalid_argument("noncanonical_protobuf");
    return canonical(result);
  }
};
} // namespace

Envelope envelope(const QJsonObject &source) {
  Envelope result;
  populate(result, source);
  return result;
}

QJsonObject logicalMessage(const Envelope &message) {
  auto result = extract(message);
  if (envelope(result).SerializeAsString() != message.SerializeAsString())
    throw std::invalid_argument("noncanonical_protobuf");
  return result;
}

std::unique_ptr<Codec> makeCodec(const QString &id) {
  if (id != "K02")
    throw std::invalid_argument("codec");
  return std::make_unique<ProtoCodec>();
}
} // namespace benchmark::codec
