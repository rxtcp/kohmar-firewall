#ifndef ADS_DEVICE_WIRE_H
#define ADS_DEVICE_WIRE_H

#include <QByteArray>
#include <QJsonObject>
#include <QStringView>
#include <optional>

namespace device {
enum class WireFormat { Json, Protobuf };

std::optional<WireFormat> wireFormat(QStringView name);
QByteArray mediaType(WireFormat format);
QByteArray encodeFrame(WireFormat format, const QJsonObject &frame);
QJsonObject decodeFrame(WireFormat format, const QByteArray &frame);
} // namespace device
#endif
