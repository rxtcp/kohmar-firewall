#include "device_wire.h"

#include <QJsonDocument>

namespace device {
#ifdef KOHMAR_DEVICE_PROTOBUF
QByteArray encodeProtobuf(const QJsonObject &frame);
QJsonObject decodeProtobuf(const QByteArray &frame);
#endif

std::optional<WireFormat> wireFormat(QStringView name) {
  if (name == u"json")
    return WireFormat::Json;
#ifdef KOHMAR_DEVICE_PROTOBUF
  if (name == u"protobuf")
    return WireFormat::Protobuf;
#endif
  return std::nullopt;
}

QByteArray mediaType(WireFormat format) {
  return format == WireFormat::Json ? QByteArrayLiteral("application/json")
                                    : QByteArrayLiteral("application/x-kohmar-device-protobuf");
}

QByteArray encodeFrame(WireFormat format, const QJsonObject &frame) {
#ifdef KOHMAR_DEVICE_PROTOBUF
  if (format == WireFormat::Protobuf)
    return encodeProtobuf(frame);
#endif
  return format == WireFormat::Json ? QJsonDocument(frame).toJson(QJsonDocument::Compact) : QByteArray{};
}

QJsonObject decodeFrame(WireFormat format, const QByteArray &frame) {
#ifdef KOHMAR_DEVICE_PROTOBUF
  if (format == WireFormat::Protobuf)
    return decodeProtobuf(frame);
#endif
  return format == WireFormat::Json ? QJsonDocument::fromJson(frame).object() : QJsonObject{};
}
} // namespace device
