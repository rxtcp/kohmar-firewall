#ifndef DETECTION_DETECTOR_RESULTS_H
#define DETECTION_DETECTOR_RESULTS_H

#include <QByteArray>
#include <QMetaType>

#include <cstdint>

namespace detection {
struct Ipv4Endpoint {
  std::uint32_t address = 0; // Network byte order.
  std::uint16_t port = 0;    // Host byte order.

  bool operator==(const Ipv4Endpoint &) const = default;
  bool operator<(const Ipv4Endpoint &other) const {
    return address < other.address || (address == other.address && port < other.port);
  }
};

enum class ObservedDirection { Unknown, Input, Output };
enum class IpProtocol : std::uint8_t { Other = 0, Icmp = 1, Tcp = 6, Udp = 17 };
enum class TcpPredictor { Unknown, Http, Ftp, Https, Ssh, Telnet, Common };
} // namespace detection

enum class FlowModelVersion : quint64 { Unknown = 0 };

struct TcpObservation {
  detection::Ipv4Endpoint source;
  detection::Ipv4Endpoint destination;
  double anomaly = 0;
  detection::TcpPredictor predictor = detection::TcpPredictor::Unknown;
  QByteArray states;
  detection::ObservedDirection direction = detection::ObservedDirection::Unknown;
  QByteArray context;
};

struct TcpCorrection {
  QByteArray states;
  detection::TcpPredictor predictor;
  QByteArray context;
};

struct FlowRuleTarget {
  detection::ObservedDirection direction = detection::ObservedDirection::Unknown;
  std::uint32_t source = 0; // Network byte order.
  std::uint32_t destination = 0;
  detection::IpProtocol protocol = detection::IpProtocol::Other;
};

struct FlowObservation {
  double flow_size_average = 0;
  int flow_new_tcp_conn_count = 0;
  double flow_udp_count = 0;
  double flow_icmp_count = 0;
  int flow_diff_ip_src_count = 0;
  double flow_low_active_conn_count = 0;
  int flow_little_count = 0;
  int flow_big_count = 0;
  double anomaly = 0;
  int winner = 0;
  FlowRuleTarget target{};
  int packetCount = 0;
  int referenceWindow = 0;
  int dimension = 8;
  double packetsPerSecond = 0.;
  FlowModelVersion modelVersion = FlowModelVersion::Unknown;
};
Q_DECLARE_METATYPE(FlowObservation)
Q_DECLARE_METATYPE(detection::IpProtocol)
Q_DECLARE_METATYPE(detection::TcpPredictor)

#endif
