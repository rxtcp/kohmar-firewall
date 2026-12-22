#pragma once

#include <QJsonObject>

namespace benchmark::wire {
#ifdef KOHMAR_GRPC
constexpr auto adapter = "T05";
constexpr auto stream = "T05";
constexpr auto route = "/kohmar.transport.v1.Exchange/Transfer";
constexpr auto media = "application/grpc+proto";
#elif defined(KOHMAR_MQTT)
constexpr auto adapter = "T10";
constexpr auto stream = "T10";
constexpr auto route = "mqtt";
constexpr auto media = "application/x-protobuf";
#elif defined(KOHMAR_ZMQ)
constexpr auto adapter = "T18";
constexpr auto stream = "T18";
constexpr auto route = "zmq";
constexpr auto media = "application/x-protobuf";
#elif defined(KOHMAR_RABBIT)
constexpr auto adapter = "T20";
constexpr auto stream = "T20";
constexpr auto route = "rabbitmq";
constexpr auto media = "application/x-protobuf";
#elif defined(KOHMAR_KAFKA)
constexpr auto adapter = "T21";
constexpr auto stream = "T21";
constexpr auto route = "kafka";
constexpr auto media = "application/x-protobuf";
#elif defined(KOHMAR_NATS)
constexpr auto adapter = "T22";
constexpr auto stream = "T22";
constexpr auto route = "nats";
constexpr auto media = "application/x-protobuf";
#elif defined(KOHMAR_QUIC)
constexpr auto adapter = "T19";
constexpr auto stream = "T19";
constexpr auto route = "quic";
constexpr auto media = "application/x-protobuf";
#elif defined(KOHMAR_WIRE_PROTO)
constexpr auto adapter = "T02";
constexpr auto stream = "T04";
constexpr int opcode = 2;
constexpr auto route = "/benchmark/v1/protobuf";
constexpr auto media = "application/x-protobuf";
#else
constexpr auto adapter = "T01";
constexpr auto stream = "T03";
constexpr int opcode = 1;
constexpr auto route = "/device/v1/exchange";
constexpr auto media = "application/json";
#endif

inline bool supports(const QByteArray &id) {
#if defined(KOHMAR_GRPC) && defined(Q_OS_LINUX)
  if (id == "T13")
    return true;
#endif
#ifdef KOHMAR_GRPC
  if (id == "T17")
    return true;
#endif
#ifdef KOHMAR_TCP
  if (id == "T16")
    return true;
#endif
#ifndef KOHMAR_WIRE_PROTO
  if (id == "T14" || id == "T15")
    return true;
#endif
#ifdef KOHMAR_UDS
#ifdef KOHMAR_WIRE_PROTO
  if (id == "T06")
#else
  if (id == "T12")
#endif
    return true;
#endif
#ifdef KOHMAR_MMAP
  if (id == "T07")
    return true;
#endif
  return !id.isEmpty() && (id == adapter || id == stream);
}
QByteArray encode(const QJsonObject &request);
QJsonObject decode(const QByteArray &response);
qsizetype encodedSize(const QJsonObject &logical);
} // namespace benchmark::wire
