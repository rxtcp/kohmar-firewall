#include "packet_receiver_impl.h"

#include <algorithm>

void PacketReceiver::Impl::PacketProcessor::FlowWindow::Attribution::observe(const FlowRuleTarget &packet) {
  if (!seen) {
    target = packet;
    seen = true;
  } else if (target.source != packet.source || target.destination != packet.destination ||
             target.direction != packet.direction || target.protocol != packet.protocol) {
    mixed = true;
  }
}

void PacketReceiver::Impl::PacketProcessor::FlowWindow::observe(const FlowRuleTarget &target,
                                                                unsigned wireLength, Clock::time_point now) {
  if (!flow_cur_count)
    firstFlowPacket = now;
  lastFlowPacket = now;
  ++flow_cur_count;
  sources.insert(target.source);
  flow_size += wireLength;
  if (wireLength < 80)
    ++flow_little_count;
  else if (wireLength > 2000)
    ++flow_big_count;
  attribution.observe(target);
}

void PacketReceiver::Impl::PacketProcessor::FlowWindow::observeTcp(const ConnectionKey &key,
                                                                   TcpSessions::Activity activity) {
  if (activity == TcpSessions::Activity::Opened)
    ++flow_new_tcp_conn_count;
  if (++tcpActivity[key] == 1 && activity == TcpSessions::Activity::UntrackedOpening)
    ++flow_new_tcp_conn_count;
}

void PacketReceiver::Impl::PacketProcessor::FlowWindow::observeUdp(const ConnectionKey &key) {
  ++udpActivity[key];
  ++flow_udp_count;
}

void PacketReceiver::Impl::PacketProcessor::FlowWindow::closeTcp(const ConnectionKey &key) {
  const auto current = tcpActivity.find(key);
  if (current != tcpActivity.end()) {
    closedTcpActivity.push_back(current->second);
    tcpActivity.erase(current);
  }
}

FlowObservation PacketReceiver::Impl::PacketProcessor::FlowWindow::summarize(int referenceWindow,
                                                                             int windowLimit,
                                                                             int minimumActivity,
                                                                             bool timedOut) const {
  const int activityWindow = referenceWindow > 0 ? referenceWindow : flow_cur_count;
  const auto isLow = [this, activityWindow, minimumActivity](int count) {
    return count * activityWindow < minimumActivity * flow_cur_count;
  };
  auto lowActivity = std::count_if(closedTcpActivity.begin(), closedTcpActivity.end(), isLow);
  const size_t connectionCount = tcpActivity.size() + udpActivity.size() + closedTcpActivity.size();
  for (const auto *activity : {&tcpActivity, &udpActivity}) {
    for (const auto &entry : *activity)
      if (isLow(entry.second))
        ++lowActivity;
  }

  FlowObservation flow{};
  flow.flow_size_average = static_cast<double>(flow_size) / flow_cur_count;
  flow.flow_diff_ip_src_count = static_cast<int>(sources.size());
  flow.packetCount = flow_cur_count;
  flow.referenceWindow = referenceWindow;
  const auto elapsed = std::chrono::duration<double>(lastFlowPacket - firstFlowPacket).count();
  flow.packetsPerSecond = timedOut || elapsed <= 0.
                              ? flow_cur_count / std::chrono::duration<double>(duration).count()
                              : (flow_cur_count - 1.) / elapsed;
  if (flow_cur_count == windowLimit && attribution.seen && !attribution.mixed &&
      attribution.target.protocol != detection::IpProtocol::Other &&
      (attribution.target.protocol != detection::IpProtocol::Tcp || flow_new_tcp_conn_count > 0))
    flow.target = attribution.target;
  flow.flow_icmp_count = 100. * flow_icmp_count / flow_cur_count;
  flow.flow_low_active_conn_count =
      connectionCount ? 100. * static_cast<double>(lowActivity) / static_cast<double>(connectionCount) : 0.;
  flow.flow_new_tcp_conn_count = flow_new_tcp_conn_count;
  flow.flow_udp_count = 100. * flow_udp_count / flow_cur_count;
  flow.flow_little_count = flow_little_count;
  flow.flow_big_count = flow_big_count;
  return flow;
}

void PacketReceiver::Impl::PacketProcessor::FlowWindow::clear() {
  flow_cur_count = 0;
  flow_size = 0;
  flow_little_count = 0;
  flow_big_count = 0;
  flow_new_tcp_conn_count = 0;
  flow_udp_count = 0;
  flow_icmp_count = 0;
  sources.clear();
  tcpActivity.clear();
  closedTcpActivity.clear();
  udpActivity.clear();
  attribution = {};
}
