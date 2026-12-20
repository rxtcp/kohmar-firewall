#pragma once

#include <QJsonObject>

namespace benchmark::wire {
#ifdef KOHMAR_WIRE_PROTO
constexpr auto adapter = "T02";
constexpr auto route = "/benchmark/v1/protobuf";
constexpr auto media = "application/x-protobuf";
#else
constexpr auto adapter = "T01";
constexpr auto route = "/device/v1/exchange";
constexpr auto media = "application/json";
#endif

QByteArray encode(const QJsonObject &request);
QJsonObject decode(const QByteArray &response);
qsizetype encodedSize(const QJsonObject &logical);
} // namespace benchmark::wire
