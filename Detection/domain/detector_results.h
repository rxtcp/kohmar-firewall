#ifndef DETECTION_DETECTOR_RESULTS_H
#define DETECTION_DETECTOR_RESULTS_H

#include <QByteArray>
#include <QMetaType>

enum class FlowModelVersion : quint64 { Unknown = 0 };

struct TcpObservation {
  unsigned int src_ip = 0;
  unsigned int dest_ip = 0;
  int src_port = 0;
  int dest_port = 0;
  unsigned int proto = 0;
  double anomaly = 0;
  int predictor = 0;
  QByteArray states;
  unsigned int direction = 0;
  QByteArray context;
};

struct TcpCorrection {
  QByteArray states;
  int predictor;
  QByteArray context;
};

struct FlowRuleTarget {
  unsigned int direction = 0;
  unsigned int source = 0;
  unsigned int destination = 0;
  unsigned int protocol = 0; // rule protocol number (1 TCP, 2 UDP, 3 ICMP)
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

#endif
