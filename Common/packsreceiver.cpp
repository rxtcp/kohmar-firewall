/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Staroletov, Chudov
 */

#include "packsreceiver.h"
#include "ads_paths.h"

#include <QFile>
#include <QLockFile>
#include <QScopeGuard>
#include <QSettings>
#include <QUuid>
#include <algorithm>
#include <chrono>
#include <cstring>
#include <fstream>
#include <iterator>

namespace {
constexpr int frameSize = ADS_FRAME_BYTES;
constexpr int maxPacketSize = ADS_CAPTURE_BYTES;
constexpr double tcpFloor = .0001;
constexpr int tcpModelOrder = 6;
constexpr size_t maximumTcpSessions = 100000;
constexpr size_t maximumTcpRecordingBytes = 16 * 1024 * 1024;
constexpr size_t tcpRecordOverhead = sizeof(QByteArray) + 2 * sizeof(void *);
constexpr auto flowWindowDuration = std::chrono::seconds(2);
constexpr std::array<const char *, 6> predictorNames{
    {"http", "ftp", "https", "ssh", "telnet", "common"}};

int predictorFor(unsigned int first, unsigned int second) {
  if (first == 80 || second == 80 || first == 8080 || second == 8080)
    return 1;
  if (first == 20 || second == 20 || first == 21 || second == 21)
    return 2;
  if (first == 443 || second == 443)
    return 3;
  if (first == 22 || second == 22)
    return 4;
  if (first == 23 || second == 23)
    return 5;
  return 6;
}

bool canLearnTcp(int protocol, unsigned int first, unsigned int second) {
  const int predictor = predictorFor(first, second);
  switch (protocol) {
  case LEARN_HTTP:
    return predictor == 1;
  case LEARN_FTP:
    return predictor == 2;
  case LEARN_HTTPS:
    return predictor == 3;
  case LEARN_SSH:
    return predictor == 4;
  case LEARN_TELNET:
    return predictor == 5;
  case LEARN_OTHER:
    return predictor == 6;
  case LEARN_ALL:
    return true;
  default:
    return false;
  }
}

bool validTcpStates(const QByteArray &states) {
  return std::all_of(states.begin(), states.end(), [](unsigned char symbol) {
    return symbol >= '0' && symbol <= '0' + 63;
  });
}

std::optional<QString> tcpTrainingEpoch(const QString &path) {
  std::ifstream input(QFile::encodeName(path).constData());
  std::string marker;
  if (!(input >> marker))
    return std::nullopt;
  if (marker != "#feedback-epoch")
    return QString{};
  std::string identifier;
  if (!(input >> identifier))
    return std::nullopt;
  const QUuid epoch(QString::fromStdString(identifier));
  return epoch.isNull() ? std::nullopt : std::optional<QString>(epoch.toString(QUuid::WithoutBraces));
}

bool appendTcpFeedback(const QString &path, const QByteArray &record, QString &error) {
  QLockFile lock(path + ".lock");
  if (!lock.tryLock(0)) {
    error = QString("Cannot lock %1").arg(path);
    return false;
  }
  QFile journal(path);
  if (!journal.open(QIODevice::ReadWrite | QIODevice::Unbuffered)) {
    error = journal.errorString();
    return false;
  }
  const auto size = journal.size();
  qint64 complete = size;
  char last = '\n';
  if (size && (!journal.seek(size - 1) || !journal.getChar(&last))) {
    error = journal.errorString();
    return false;
  }
  if (last != '\n') {
    const auto start = std::max<qint64>(0, size - PacksReceiver::maximumRecordedTcpStates * 4 - 128);
    if (!journal.seek(start)) {
      error = journal.errorString();
      return false;
    }
    const auto end = journal.read(size - start);
    const auto boundary = end.lastIndexOf('\n');
    if (end.size() != size - start || (boundary < 0 && start != 0)) {
      error = QStringLiteral("Cannot locate the last complete feedback record");
      return false;
    }
    complete = start + boundary + 1;
  }
  if (complete != size && !journal.resize(complete)) {
    error = journal.errorString();
    return false;
  }
  if (journal.seek(complete) && journal.write(record) == record.size()) {
    int flushed;
    do {
      flushed = fdatasync(journal.handle());
    } while (flushed < 0 && errno == EINTR);
    if (!flushed)
      return true;
    error = QString::fromLocal8Bit(strerror(errno));
  } else {
    error = journal.errorString();
  }
  if (!journal.resize(complete))
    error += QStringLiteral(". An incomplete record remains on disk.");
  return false;
}

FlowFeatures flowFeatures(const AnomalyNodeFlow &flow) {
  const double scale = flow.referenceWindow > 0 && flow.packetCount > 0
                           ? static_cast<double>(flow.referenceWindow) / flow.packetCount
                           : 1.;
  return {{flow.flow_size_average, static_cast<double>(flow.flow_diff_ip_src_count), flow.flow_icmp_count,
           flow.flow_low_active_conn_count, scale * flow.flow_new_tcp_conn_count, flow.flow_udp_count,
           scale * flow.flow_little_count, scale * flow.flow_big_count, flow.packetsPerSecond},
          flow.dimension};
}

std::unique_ptr<SampleSom> makeFlowSample(const FlowFeatures &features, double label) {
  auto sample = std::make_unique<SampleSom>(features.dimension);
  sample->setAnomaly(label);
  for (int i = 0; i < 8; ++i)
    sample->setKoeff(i, features.values[i]);
  if (features.dimension == 9)
    sample->setKoeff(8, features.values[8]);
  return sample;
}
} // namespace

PacksReceiver::PacksReceiver(DetectorScorers detectors) : scorers(std::move(detectors)) {
  loadSettings();
  tcpModels.load(training.tcpFeedback);
  installFlowModel(FlowModelState::prepare(flow_packs_max_count, training));
  if (!scorers.tcp) {
    scorers.tcp = [this](const TcpSequence &input) {
      return tcpModels.predictors[input.predictor - 1].scoreWindow(input.history, input.contextLength,
                                                                   tcpFloor);
    };
  }
  if (!scorers.flow) {
    scorers.flow = [this](const FlowFeatures &features) -> std::optional<FlowScore> {
      if (!flowState.trained)
        return std::nullopt;
      const auto sample = makeFlowSample(features, 0.);
      FlowScore result{0., -1};
      result.anomaly = flowState.map->score(sample.get(), &result.winner);
      return result;
    };
  }
}

PacksReceiver::~PacksReceiver() {
  stop();
  qDeleteAll(flow_learning_samples);
}

void PacksReceiver::start() {
  try {
    StdThread::start([this] { run(); });
  } catch (const std::system_error &error) {
    reportCaptureFailure(tr("Cannot start packet capture: %1").arg(QString::fromLocal8Bit(error.what())));
  }
}

void PacksReceiver::run() {
  ConfigReader config(QFile::encodeName(AdsPaths::file("readerd.conf")).constData());
  if (!config.isOk()) {
    reportCaptureFailure("Cannot read readerd.conf");
    return;
  }

  std::map<std::string, std::string> properties;
  config.getAllGlobalProperties(properties);
  for (const auto &[key, value] : properties) {
    // The ring now advertises its size. Older installations still have this key.
    if (key != "max_buffer_memory" && key != "buffer_delay" &&
        key != "logging" && key != "sniffer_memory_map_size") {
      reportCaptureFailure(QString("Unknown readerd.conf option: %1").arg(QString::fromStdString(key)));
      return;
    }
  }
  const auto number = [&](const char *key, int fallback) {
    return properties.count(key) ? config.getGlobalProperty(key, -1) : fallback;
  };
  bufferLength = number("max_buffer_memory", 40 * 1024 * 1024);
  delay = number("buffer_delay", 100);
  const auto logging = config.getGlobalProperty("logging", "on");
  if (bufferLength < static_cast<int>(sizeof(CapturedPacket)) || bufferLength > ADS_MAX_RING_BYTES) {
    reportCaptureFailure("Invalid max_buffer_memory in readerd.conf");
    return;
  }
  if (delay < 1 || delay > 60000) {
    reportCaptureFailure("Invalid buffer_delay in readerd.conf");
    return;
  }
  if (logging != "on" && logging != "off") {
    reportCaptureFailure("Invalid logging in readerd.conf");
    return;
  }
  try {
    outputQueue.resize(bufferLength / sizeof(CapturedPacket));
  } catch (const std::bad_alloc &) {
    reportCaptureFailure("Cannot allocate the configured packet buffer");
    return;
  }

  if (logging == "on")
    ownedLogger.reset(new PrintfLogger());
  else
    ownedLogger.reset(new NullLogger());
  logger = ownedLogger.get();

  try {
    outputThread = std::make_unique<OutputThread>(this);
    kernelReaderThread = std::make_unique<KernelDataReaderThread>(this);
    const auto failure = [this](const QString &message) {
      requestCaptureStop();
      reportCaptureFailure(tr("Packet capture worker failed: %1").arg(message));
    };
    connect(outputThread.get(), &StdThread::workerFailed, this, failure, Qt::DirectConnection);
    connect(kernelReaderThread.get(), &StdThread::workerFailed, this, failure, Qt::DirectConnection);
    outputThread->start([thread = outputThread.get()] { thread->run(); });
    kernelReaderThread->start([thread = kernelReaderThread.get()] { thread->run(); });
  } catch (const std::exception &error) {
    requestCaptureStop();
    if (outputThread)
      outputThread->wait();
    reportCaptureFailure(tr("Cannot start packet capture workers: %1").arg(QString::fromLocal8Bit(error.what())));
  }
}

void PacksReceiver::requestCaptureStop() {
  {
    std::lock_guard<std::mutex> lock(outputMutex);
    stopping = true;
  }
  outputReady.notify_all();
  stopRequested.notify_all();
}

void PacksReceiver::stop() {
  requestCaptureStop();
  wait();
  if (kernelReaderThread)
    kernelReaderThread->wait();
  if (outputThread)
    outputThread->wait();
}

const char *PacksReceiver::protocol_from_number(int n) {
  switch (n) {
  case 0:
    return "tcp_dummy";
  case 1:
    return "icmp";
  case 2:
    return "igmp";
  case 4:
    return "ipip";
  case 6:
    return "tcp";
  case 8:
    return "egp";
  case 12:
    return "pup";
  case 17:
    return "udp";
  case 22:
    return "idp";
  case 29:
    return "tp";
  case 41:
    return "ipv6_header";
  case 43:
    return "ipv6_routing";
  case 44:
    return "ipv6_fragment";
  case 46:
    return "vsvp";
  case 47:
    return "gre";
  case 50:
    return "esp";
  case 51:
    return "ah";
  case 58:
    return "icmpv6";
  case 59:
    return "ipv6_none";
  case 60:
    return "ipv6_dstopts";
  case 92:
    return "mtp";
  case 98:
    return "encap";
  case 103:
    return "pim";
  case 108:
    return "comp";
  case 132:
    return "sctp";
  case 255:
    return "raw";
  }
  return "unknown";
}

void PacksReceiver::setIsLearnTcp(bool enabled, int protocol) {
  std::lock_guard<std::mutex> lock(processingMutex);
  if (enabled && !isLearnTcp) {
    completedSequences.clear();
    tcpLearningBytes = 0;
    for (auto &entry : connections_tcp) {
      entry.second.learningString.clear();
      entry.second.recordCurrentSession = false;
    }
    std::lock_guard<std::mutex> captureLock(outputMutex);
    tcpAfterSequence = captureSequence();
  }
  isLearnTcp = enabled;
  learnedProtocol = protocol;
}

bool PacksReceiver::getIsLearnTcp() {
  std::lock_guard<std::mutex> lock(processingMutex);
  return isLearnTcp;
}

void PacksReceiver::setIsLearnFlow(bool enabled) {
  std::lock_guard<std::mutex> lock(processingMutex);
  if (isLearnFlow != enabled) {
    isLearnFlow = enabled;
    if (enabled)
      missedFlowLearningSamples = 0;
    resetFlowBoundary();
  }
}

void PacksReceiver::resetFlowBoundary() {
  ++flowGeneration;
  // Keep frames already published in the kernel ring out of the next recording window.
  std::lock_guard<std::mutex> lock(outputMutex);
  flowAfterSequence = captureSequence();
}

__u64 PacksReceiver::captureSequence() const {
  if (captureRing)
    if (const auto observed = captureRing->publication())
      return observed->sequence;
  return captureReadThrough;
}

bool PacksReceiver::getIsLearnFlow() {
  std::lock_guard<std::mutex> lock(processingMutex);
  return isLearnFlow;
}

void PacksReceiver::archive(Connection &connection) {
  if (connection.captureGeneration != captureGeneration) {
    discardRecording(connection);
  } else if (!connection.learningString.isEmpty()) {
    completedSequences.append(std::move(connection.learningString));
  }
}

void PacksReceiver::discardRecording(Connection &connection) {
  if (!connection.learningString.isEmpty()) {
    tcpLearningBytes -= tcpRecordOverhead + connection.learningString.size();
    connection.learningString.clear();
  }
  connection.recordCurrentSession = false;
}

void PacksReceiver::OutputThread::resetAfterCaptureGap(__u64 sequence, __u64 producerLosses) {
  ++receiver->captureGeneration;
  resetFlowWindow();
  lastCaptureSequence = sequence;
  lastProducerLosses = producerLosses;
}

void PacksReceiver::OutputThread::Attribution::observe(const FlowRuleTarget &packet) {
  if (!seen) {
    target = packet;
    seen = true;
  } else if (target.source != packet.source || target.destination != packet.destination ||
             target.direction != packet.direction || target.protocol != packet.protocol) {
    mixed = true;
  }
}

void PacksReceiver::OutputThread::processing_packet(const char *data, int len, AdsCaptureInfo info,
                                                   Clock::time_point now, __u64 capturedSequence) {
  iphdr ip{};
  if (len < static_cast<int>(sizeof(ip)))
    return;
  std::memcpy(&ip, data, sizeof(ip));
  const int ipLength = ip.ihl * 4;
  unsigned wireLength = ntohs(ip.tot_len);
  if (wireLength == 0 && ip.protocol == IPPROTO_TCP && info.wire_length > 65535)
    wireLength = info.wire_length;
  if (ip.version != 4 || ipLength < static_cast<int>(sizeof(ip)) || ipLength > len ||
      wireLength < static_cast<unsigned>(ipLength) || (wireLength > static_cast<unsigned>(len) &&
          (len != maxPacketSize || info.wire_length != wireLength)))
    return;

  const int transportLength = std::min(wireLength, static_cast<unsigned>(len)) - ipLength;
  if (ntohs(ip.frag_off) & 0x3fff)
    return; // Capture points normally see reassembled datagrams.
  tcphdr tcp{};
  unsigned srcPort = 0, destPort = 0, proto = 0;
  unsigned tcpPayloadBytes = 0;
  if (ip.protocol == IPPROTO_TCP) {
    if (transportLength < static_cast<int>(sizeof(tcp)))
      return;
    std::memcpy(&tcp, data + ipLength, sizeof(tcp));
    if (tcp.doff * 4 < static_cast<int>(sizeof(tcp)) || tcp.doff * 4 > transportLength)
      return;
    srcPort = ntohs(tcp.source);
    destPort = ntohs(tcp.dest);
    proto = 1;
    tcpPayloadBytes = wireLength - ipLength - tcp.doff * 4;
  } else if (ip.protocol == IPPROTO_UDP) {
    udphdr udp{};
    if (transportLength < static_cast<int>(sizeof(udp)))
      return;
    std::memcpy(&udp, data + ipLength, sizeof(udp));
    const auto udpLength = ntohs(udp.len);
    if (udpLength < sizeof(udp) || unsigned(udpLength) > wireLength - ipLength)
      return;
    srcPort = ntohs(udp.source);
    destPort = ntohs(udp.dest);
    proto = 2;
  } else if (ip.protocol == IPPROTO_ICMP) {
    if (transportLength < 8)
      return;
    proto = 3;
  }

  std::lock_guard<std::mutex> lock(receiver->processingMutex);
  if (capturedSequence) {
    if ((lastCaptureSequence && capturedSequence != lastCaptureSequence + 1) ||
        info.dropped_before != lastProducerLosses) {
      resetAfterCaptureGap(capturedSequence, info.dropped_before);
    }
    lastCaptureSequence = capturedSequence;
    lastProducerLosses = info.dropped_before;
  }
  const auto currentGeneration = receiver->flowGeneration;
  const bool observeFlow = !capturedSequence || capturedSequence > receiver->flowAfterSequence;
  const unsigned direction = info.direction <= 2 ? info.direction : 0;
  if (observeFlow) {
    if (flowGeneration != currentGeneration) {
      resetFlowWindow();
      flowGeneration = currentGeneration;
    }
    if (flow_cur_count && now - firstFlowPacket >= flowWindowDuration)
      finishFlowWindow(true);
    if (!flow_cur_count)
      firstFlowPacket = now;
    lastFlowPacket = now;
    ++flow_cur_count;
    sources.insert(ip.saddr);
    flow_size += wireLength;
    if (wireLength < 80)
      ++flow_little_count;
    else if (wireLength > 2000)
      ++flow_big_count;
    attribution.observe({direction, ip.saddr, ip.daddr, proto});
  }

  expireConnections(now, observeFlow);
  Endpoint source(ip.saddr, srcPort), destination(ip.daddr, destPort);
  const ConnectionKey key = std::minmax(source, destination);
  if (proto == 1) {
    std::ostringstream trace;
    processTcp(ip, tcp, key, direction, now, observeFlow, capturedSequence, tcpPayloadBytes, trace);
    if (receiver->logger)
      receiver->logger->log(trace.str());
  } else if (observeFlow && proto == 2) {
    ++udpActivity[key];
    ++flow_udp_count;
  } else if (observeFlow && proto == 3) {
    ++flow_icmp_count;
  }
  if (observeFlow && flow_cur_count >= receiver->flow_packs_max_count)
    finishFlowWindow();
}

void PacksReceiver::OutputThread::expireConnections(Clock::time_point now, bool observeFlow) {
  if (now < nextExpiry)
    return;
  auto &connections = receiver->connections_tcp;
  for (auto it = connections.begin(); it != connections.end();) {
    if (now - it->second.lastSeen >= std::chrono::minutes(5)) {
      if (observeFlow)
        finishTcpSession(it->first);
      receiver->archive(it->second);
      it = connections.erase(it);
    } else {
      ++it;
    }
  }
  nextExpiry = now + std::chrono::minutes(1);
}

void PacksReceiver::OutputThread::finishTcpSession(const ConnectionKey &key) {
  const auto current = tcpActivity.find(key);
  if (current != tcpActivity.end()) {
    closedTcpActivity.push_back(current->second);
    tcpActivity.erase(current);
  }
}

void PacksReceiver::OutputThread::processTcp(const iphdr &ip, const tcphdr &tcp,
    const ConnectionKey &key, unsigned direction, Clock::time_point now, bool observeFlow,
    __u64 capturedSequence, unsigned payloadBytes,
    std::ostringstream &trace) {
  auto &connections = receiver->connections_tcp;
  auto it = connections.find(key);
  const int srcPort = ntohs(tcp.source), destPort = ntohs(tcp.dest);
  const bool first = key.first == Endpoint(ip.saddr, srcPort);
  const unsigned side = first ? 0 : 1;
  const unsigned opposite = 1 - side;
  const bool opening = tcp.syn && !tcp.ack;
  const auto sequence = ntohl(tcp.seq);
  const auto synEnd = sequence + payloadBytes + 1;
  const auto acknowledgement = ntohl(tcp.ack_seq);
  const bool recording = receiver->isLearnTcp && canLearnTcp(receiver->learnedProtocol, srcPort, destPort);
  if (it != connections.end()) {
    const auto &old = it->second;
    const auto &previousSyn = old.openings[side];
    const auto &reply = old.synAcks[opposite];
    const bool followsReply = reply.seen && ntohl(reply.acknowledgement) == synEnd;
    const bool newSession = opening && (previousSyn ? *previousSyn != sequence :
        (!old.openings[opposite] && !followsReply) || old.established || old.finEnd[0] || old.finEnd[1]);
    if (now - old.lastSeen >= std::chrono::minutes(5) || newSession) {
      if (observeFlow)
        finishTcpSession(key);
      receiver->archive(it->second);
      connections.erase(it);
      it = connections.end();
    }
  }
  if (it == connections.end()) {
    if (connections.size() >= maximumTcpSessions) {
      if (observeFlow && ++tcpActivity[key] == 1 && opening)
        ++flow_new_tcp_conn_count;
      return;
    }
    it = connections.emplace(key, Connection{}).first;
    it->second.captureGeneration = receiver->captureGeneration;
    it->second.recordCurrentSession = recording && tcp.syn && !tcp.rst &&
        (!capturedSequence || capturedSequence > receiver->tcpAfterSequence);
    if (opening && observeFlow)
      ++flow_new_tcp_conn_count;
  }
  if (observeFlow)
    ++tcpActivity[key];
  auto &connection = it->second;
  if (connection.captureGeneration != receiver->captureGeneration) {
    receiver->discardRecording(connection);
    connection.states.clear();
    connection.captureGeneration = receiver->captureGeneration;
  }
  connection.lastSeen = now;
  if (opening) {
    if (connection.openings[side])
      return;
    connection.openings[side] = sequence;
    connection.openingEnd[side] = synEnd;
  } else if (tcp.syn && tcp.ack) {
    auto &reply = connection.synAcks[first ? 0 : 1];
    if (reply.seen && reply.sequence == tcp.seq && reply.acknowledgement == tcp.ack_seq)
      return;
    reply = {tcp.seq, tcp.ack_seq, true};
  }
  const char state = '0' + tcp.syn + 2 * tcp.ack + 4 * tcp.psh + 8 * tcp.rst +
                     16 * tcp.urg + 32 * tcp.fin;
  connection.states.append(state);
  const int window = std::min(receiver->states_count, int(connection.states.size()));
  const int retained = window + tcpModelOrder;
  if (connection.states.size() > retained)
    connection.states.remove(0, connection.states.size() - retained);
  const int preceding = connection.states.size() - window;
  const auto states = connection.states.right(window);
  trace << "states: " << states.constData();
  if (recording) {
    const auto additionalBytes = 1 + (connection.learningString.isEmpty() ? tcpRecordOverhead : 0);
    if (connection.recordCurrentSession) {
      if (connection.learningString.size() >= maximumRecordedTcpStates ||
          receiver->tcpLearningBytes > maximumTcpRecordingBytes - additionalBytes) {
        receiver->discardRecording(connection);
      } else {
        connection.learningString.append(state);
        receiver->tcpLearningBytes += additionalBytes;
      }
    }
  } else {
    const int predictor = predictorFor(srcPort, destPort);
    const auto history = std::string_view(connection.states.constData(), connection.states.size());
    const auto score = receiver->scorers.tcp({history, static_cast<std::size_t>(preceding), predictor});
    if (score) {
      trace << " " << predictorNames[predictor - 1] << " score=" << *score;
      std::lock_guard<std::mutex> queueLock(receiver->anomalyMutex);
      if (receiver->anomalyQueueTcp.size() >= anomalyQueueLimit) {
        receiver->anomalyQueueTcp.pop();
        ++receiver->droppedAnomalies;
      }
      receiver->anomalyQueueTcp.push({ip.saddr, ip.daddr, srcPort, destPort, _TCP, *score, predictor, states,
                                      direction, connection.states.left(preceding)});
    }
  }
  if (tcp.fin && !connection.finEnd[side]) {
    connection.finEnd[side] = sequence + payloadBytes + 1;
    connection.finAcknowledged[side] = connection.peerAcknowledgements[side] == connection.finEnd[side];
  }
  if (tcp.ack && !tcp.syn && !tcp.rst) {
    connection.established = true;
    auto &acknowledged = connection.peerAcknowledgements[opposite];
    if (!acknowledged || qint32(acknowledgement - *acknowledged) > 0)
      acknowledged = acknowledgement;
    if (connection.finEnd[opposite] && acknowledgement == *connection.finEnd[opposite])
      connection.finAcknowledged[opposite] = true;
  }
  const auto expected = connection.peerAcknowledgements[side];
  const bool reset = tcp.rst && ((expected && sequence == *expected) ||
      (!connection.established && tcp.ack && connection.openingEnd[opposite] &&
       acknowledgement == *connection.openingEnd[opposite]));
  if (reset || (connection.finAcknowledged[0] && connection.finAcknowledged[1])) {
    if (observeFlow)
      finishTcpSession(key);
    receiver->archive(connection);
    connections.erase(it);
  }
}

std::unique_ptr<SampleSom> makeFlowSample(const AnomalyNodeFlow &flow) {
  return makeFlowSample(flowFeatures(flow), flow.anomaly);
}

void PacksReceiver::OutputThread::finishFlowWindow(bool timedOut) {
  const int activityWindow =
      receiver->flowState.referenceWindow > 0 ? receiver->flowState.referenceWindow : flow_cur_count;
  const auto isLow = [this, activityWindow](int count) {
    return count * activityWindow < receiver->flow_min_count_packs_in_conn * flow_cur_count;
  };
  int lowActivity = std::count_if(closedTcpActivity.begin(), closedTcpActivity.end(), isLow);
  const size_t connectionCount = tcpActivity.size() + udpActivity.size() + closedTcpActivity.size();
  for (const auto *activity : {&tcpActivity, &udpActivity}) {
    for (const auto &entry : *activity)
      if (isLow(entry.second))
        ++lowActivity;
  }

  AnomalyNodeFlow flow{};
  flow.flow_size_average = static_cast<double>(flow_size) / flow_cur_count;
  flow.flow_diff_ip_src_count = static_cast<int>(sources.size());
  flow.packetCount = flow_cur_count;
  flow.referenceWindow = receiver->flowState.referenceWindow;
  flow.dimension = receiver->flowState.dimension;
  flow.modelVersion = receiver->flowState.version;
  const auto duration = std::chrono::duration<double>(lastFlowPacket - firstFlowPacket).count();
  flow.packetsPerSecond = timedOut || duration <= 0.
      ? flow_cur_count / std::chrono::duration<double>(flowWindowDuration).count()
      : (flow_cur_count - 1.) / duration;
  if (flow_cur_count == receiver->flow_packs_max_count &&
      attribution.seen && !attribution.mixed && attribution.target.protocol &&
      (attribution.target.protocol != 1 || flow_new_tcp_conn_count > 0))
    flow.target = attribution.target;
  flow.flow_icmp_count = 100. * flow_icmp_count / flow_cur_count;
  flow.flow_low_active_conn_count = connectionCount ? 100. * lowActivity / connectionCount : 0.;
  flow.flow_new_tcp_conn_count = flow_new_tcp_conn_count;
  flow.flow_udp_count = 100. * flow_udp_count / flow_cur_count;
  flow.flow_little_count = flow_little_count;
  flow.flow_big_count = flow_big_count;

  if (receiver->logger) {
    std::ostringstream trace;
    trace << "size_average=" << flow.flow_size_average
          << " little=" << flow.flow_little_count << " big=" << flow.flow_big_count
          << " diff_ip_p=" << flow.flow_diff_ip_src_count
          << " icmp_p=" << flow.flow_icmp_count << " low=" << flow.flow_low_active_conn_count
          << " tcp_p=" << flow.flow_new_tcp_conn_count << " udp_p=" << flow.flow_udp_count;
    receiver->logger->log(trace.str());
  }

  if (receiver->isLearnFlow) {
    if (receiver->flow_learning_samples.size() < SampleSom::maximumTrainingRecords) {
      auto sample = makeFlowSample(flow);
      sample->setAnomaly(receiver->flow_cur_anomaly);
      receiver->flow_learning_samples.append(sample.release());
    } else if (receiver->missedFlowLearningSamples < std::numeric_limits<unsigned>::max()) {
      ++receiver->missedFlowLearningSamples;
    }
  } else {
    const auto score = receiver->scorers.flow(flowFeatures(flow));
    if (score && score->winner >= 0) {
      flow.anomaly = score->anomaly;
      flow.winner = score->winner;
      std::lock_guard<std::mutex> queueLock(receiver->anomalyMutex);
      if (receiver->anomalyQueueFlow.size() >= anomalyQueueLimit) {
        receiver->anomalyQueueFlow.pop();
        ++receiver->droppedAnomalies;
      }
      receiver->anomalyQueueFlow.push(flow);
    }
  }

  resetFlowWindow();
}

void PacksReceiver::OutputThread::resetFlowWindow() {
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

void PacksReceiver::OutputThread::run() {
  std::unique_lock<std::mutex> lock(receiver->outputMutex);
  while (true) {
    const auto idleDeadline = Clock::now() + flowWindowDuration;
    const auto deadline = flow_cur_count ? std::min(idleDeadline, firstFlowPacket + flowWindowDuration)
                                         : idleDeadline;
    const bool ready = receiver->outputReady.wait_until(lock, deadline, [this] {
      return receiver->stopping || receiver->queuedPackets;
    });
    if (receiver->stopping)
      return;
    if (!ready) {
      auto published = receiver->captureRing ? receiver->captureRing->publication() : std::nullopt;
      if (flow_cur_count && receiver->captureRing &&
          (!published || published->sequence > receiver->captureReadThrough)) {
        receiver->pollCapture = true;
        receiver->stopRequested.notify_one();
        receiver->outputReady.wait_for(lock, std::chrono::milliseconds(10));
        continue;
      }
      lock.unlock();
      {
        std::lock_guard<std::mutex> processing(receiver->processingMutex);
        const auto now = Clock::now();
        if (published && (published->sequence > lastCaptureSequence ||
                          published->dropped != lastProducerLosses))
          resetAfterCaptureGap(published->sequence, published->dropped);
        if (flow_cur_count && now - firstFlowPacket >= flowWindowDuration) {
          if (flowGeneration == receiver->flowGeneration)
            finishFlowWindow(true);
          else
            resetFlowWindow();
        }
        expireConnections(now, true);
      }
      lock.lock();
      continue;
    }

    const auto packet = receiver->outputQueue[receiver->outputHead];
    receiver->outputHead = (receiver->outputHead + 1) % receiver->outputQueue.size();
    --receiver->queuedPackets;
    lock.unlock();
    const auto capturedAt = packet.info.captured_at_ns
        ? Clock::time_point(std::chrono::nanoseconds(packet.info.captured_at_ns)) : Clock::now();
    processing_packet(packet.bytes.data(), packet.length, packet.info,
                      capturedAt, packet.sequence);
    lock.lock();
  }
}

void PacksReceiver::KernelDataReaderThread::run() {
  const auto waitForPoll = [this](std::chrono::milliseconds delay) {
    std::unique_lock<std::mutex> lock(receiver->outputMutex);
    receiver->stopRequested.wait_for(lock, delay, [this] {
      return receiver->stopping || receiver->pollCapture;
    });
    receiver->pollCapture = false;
  };
  int fd = -1;
  while (!receiver->stopping && fd < 0) {
    fd = open(ADS_CAPTURE_DEVICE, O_RDWR | O_CLOEXEC);
    if (fd >= 0)
      break;
    const auto error = errno;
    if (error == EINTR)
      continue;
    receiver->reportCaptureFailure(QString("open /dev/ads_sniff_mmap: %1").arg(strerror(error)));
    if (error != ENOENT && error != ENODEV && error != EBUSY)
      return;
    waitForPoll(std::chrono::milliseconds(200));
  }
  if (fd < 0)
    return;
  bool live = false;
  const size_t mappedSize = PacketRingReader::mappingSize(fd, &live);
  if (!mappedSize) {
    const int error = errno;
    close(fd);
    receiver->reportCaptureFailure(QString("read /dev/ads_sniff_mmap layout: %1").arg(strerror(error)));
    return;
  }
  const int frameCount = static_cast<int>(mappedSize / frameSize);

  void *address = mmap(nullptr, mappedSize, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  const int mapError = errno;
  close(fd);
  if (address == MAP_FAILED) {
    receiver->reportCaptureFailure(QString("mmap /dev/ads_sniff_mmap: %1").arg(strerror(mapError)));
    return;
  }

  const auto unmap = [mappedSize](char *data) { munmap(data, mappedSize); };
  std::unique_ptr<char, decltype(unmap)> mapping(static_cast<char *>(address), unmap);
  PacketRingReader ring(mapping.get(), frameCount);
  if (!ring.compatible()) {
    receiver->reportCaptureFailure("Incompatible packet ring. Use ADS and the kernel module from the same revision.");
    return;
  }
  std::optional<PacketRingReader::Publication> initial;
  while (!receiver->stopping && !(initial = ring.publication()))
    waitForPoll(std::chrono::milliseconds(receiver->delay));
  if (!initial)
    return;
  if (live)
    ring.skipPublished(*initial);
  {
    std::lock_guard<std::mutex> lock(receiver->outputMutex);
    receiver->captureRing = &ring;
    receiver->captureReadThrough = ring.consumedSequence();
  }
  const auto detach = qScopeGuard([this] {
    std::lock_guard<std::mutex> lock(receiver->outputMutex);
    receiver->captureRing = nullptr;
  });
  receiver->clearCaptureFailure();
  __u64 producerLosses = live ? initial->dropped : 0;
  while (!receiver->stopping) {
    const auto observed = ring.publication();
    if (!observed) {
      waitForPoll(std::chrono::milliseconds(receiver->delay));
      continue;
    }
    if (observed->dropped >= producerLosses)
      receiver->droppedCapture += observed->dropped - producerLosses;
    producerLosses = observed->dropped;
    const auto skipped = ring.readAvailable(*observed, receiver->stopping,
        [this](const char *payload, int size, AdsCaptureInfo info, __u64 sequence) {
      {
        std::lock_guard<std::mutex> lock(receiver->outputMutex);
        auto &queue = receiver->outputQueue;
        if (receiver->queuedPackets == queue.size()) {
          ++receiver->droppedCapture;
          return;
        }
        auto &packet = queue[(receiver->outputHead + receiver->queuedPackets) % queue.size()];
        std::memcpy(packet.bytes.data(), payload, size);
        packet.length = size;
        packet.info = info;
        packet.sequence = sequence;
        ++receiver->queuedPackets;
      }
      receiver->outputReady.notify_one();
    });
    receiver->droppedCapture += skipped;
    {
      std::lock_guard<std::mutex> lock(receiver->outputMutex);
      receiver->captureReadThrough = ring.consumedSequence();
    }
    receiver->outputReady.notify_one();
    waitForPoll(std::chrono::milliseconds(receiver->delay));
  }
}

QList<QByteArray> PacksReceiver::getLearningStrings(int protocol, int *maxLength) {
  std::lock_guard<std::mutex> lock(processingMutex);
  QList<QByteArray> sequences;
  *maxLength = 0;
  if (!isLearnTcp && protocol == learnedProtocol) {
    sequences = completedSequences;
    for (const auto &entry : connections_tcp) {
      if (entry.second.captureGeneration == captureGeneration && !entry.second.learningString.isEmpty())
        sequences.append(entry.second.learningString);
    }
    for (const auto &sequence : sequences)
      *maxLength = std::max(*maxLength, static_cast<int>(sequence.size()));
  }
  return sequences;
}

bool PacksReceiver::getTcpAnomalyFromQueue(AnomalyNodeTCP *result) {
  std::lock_guard<std::mutex> lock(anomalyMutex);
  if (anomalyQueueTcp.empty())
    return false;
  *result = std::move(anomalyQueueTcp.front());
  anomalyQueueTcp.pop();
  return true;
}

bool PacksReceiver::getFlowAnomalyFromQueue(AnomalyNodeFlow *result) {
  std::lock_guard<std::mutex> lock(anomalyMutex);
  if (anomalyQueueFlow.empty())
    return false;
  *result = anomalyQueueFlow.front();
  anomalyQueueFlow.pop();
  return true;
}

quint64 PacksReceiver::droppedAnomalyCount() {
  std::lock_guard<std::mutex> lock(anomalyMutex);
  return droppedAnomalies;
}

void PacksReceiver::loadSettings() {
  QSettings settings(AdsPaths::file("ads.settings"), QSettings::IniFormat);
  const auto readInt = [&settings](const char *key, int &value, int low, int high) {
    bool ok = false;
    const int parsed = settings.value(key).toInt(&ok);
    if (ok && parsed >= low && parsed <= high)
      value = parsed;
  };
  const auto readBool = [&settings](const char *key, bool &value) {
    const QString parsed = settings.value(key).toString();
    if (parsed == "true" || parsed == "false")
      value = parsed == "true";
  };
  static_cast<SomTrainingParameters &>(training) = SomTrainingParameters::fromSettings(settings);
  const auto readDouble = [&settings](const char *key, double &value, double low, double high) {
    bool ok = false;
    const double input = settings.value(key).toDouble(&ok);
    if (ok && input >= low && input <= high)
      value = input;
  };
  readDouble("tcp_feedback", training.tcpFeedback, 0., 99.99);
  readInt("tcp_anomaly_depth", states_count, 2, 6);
  readInt("tcp_anomaly_limit", tcp_anomaly_limit, minimumTcpThreshold, 100);
  readInt("tcp_drop_ports", tcp_drop_ports, 1, 3);
  readBool("tcp_generate_rules", tcp_generate_rules);
  readInt("flow_packs_max_count", flow_packs_max_count, minimumFlowWindow, SampleSom::maximumWindow);
  readInt("flow_min_count_packs_in_conn", flow_min_count_packs_in_conn, 0, 20);
  readInt("flow_anomaly_limit", flow_anomaly_limit, 0, 100);
  readBool("flow_generate_rules", flow_generate_rules);
}

int PacksReceiver::getTcpAnomalyLimit() { return tcp_anomaly_limit; }
int PacksReceiver::getTcpDepth() { return states_count; }
bool PacksReceiver::getTcpGenerateRules() { return tcp_generate_rules; }
int PacksReceiver::getTcpDropPorts() { return tcp_drop_ports; }
int PacksReceiver::getFlowAnomalyLimit() { return flow_anomaly_limit; }
bool PacksReceiver::getFlowGenerateRules() { return flow_generate_rules; }
int PacksReceiver::getFlowMinCountPacksInConn() { return flow_min_count_packs_in_conn; }

int PacksReceiver::getFlowPacksMaxCount() {
  std::lock_guard<std::mutex> lock(processingMutex);
  return flow_packs_max_count;
}

bool PacksReceiver::packCanLearned(unsigned int portDest, unsigned int portSrc) {
  std::lock_guard<std::mutex> lock(processingMutex);
  return canLearnTcp(learnedProtocol, portDest, portSrc);
}

void PacksReceiver::TcpModels::load(double feedbackCoefficient) {
  for (size_t index = 0; index < predictorNames.size(); ++index) {
    const QString name = QString::fromLatin1(predictorNames[index]);
    Samples samples;
    const int count = samples.loadFromFile(QFile::encodeName(AdsPaths::file(name + ".samples")).constData(),
                                           &feedbackEpochs[index], '0', '0' + 63);
    if (count <= 0) {
      qWarning() << "No training sequences for TCP model" << name;
      errors.append(name);
      continue;
    }

    auto &predictor = predictors[index];
    predictor.init(64, .0001, 0., tcpFloor, 1.05, tcpModelOrder, feedbackCoefficient, '0');
    auto graph = AdsPaths::file(name + ".dot");
    graph.chop(4);
    predictor.setName(graph);
    predictor.learn(&samples);
    QFile feedback(AdsPaths::file(name + ".feedback"));
    if (feedback.open(QIODevice::ReadOnly)) {
      while (!feedback.atEnd()) {
        const auto line = feedback.readLine();
        if (!line.endsWith('\n'))
          break;
        const auto fields = line.simplified().split(' ');
        const auto epoch = feedbackEpochs[index].isEmpty() ? QByteArray("-") : feedbackEpochs[index].toLatin1();
        const bool legacy = fields.size() == 2 && epoch == "-";
        if (!legacy && (fields.size() != 4 || fields[0] != epoch))
          continue;
        bool ok = false;
        const double coefficient = fields[legacy ? 0 : 1].toDouble(&ok);
        if (!ok || !std::isfinite(coefficient) || coefficient < 0. || coefficient > 99.99)
          continue;
        const QByteArray states = QByteArray::fromHex(fields.last());
        const auto prefix = legacy || fields[2] == "-" ? QByteArray() : QByteArray::fromHex(fields[2]);
        if (states.isEmpty() || states.toHex() != fields.last() || !validTcpStates(states) ||
            (!legacy && fields[2] != "-" && (prefix.toHex() != fields[2] || !validTcpStates(prefix))))
          continue;
        predictor.setRetrainCoefficient(coefficient);
        const auto history = prefix + states;
        predictor.retrainForSeq(std::string_view(history.constData(), history.size()), prefix.size());
      }
      predictor.setRetrainCoefficient(feedbackCoefficient);
    } else if (feedback.exists()) {
      qWarning() << "Could not read TCP feedback" << feedback.fileName() << feedback.errorString();
    }
  }
}

void PacksReceiver::setCurFlowAnomaly(double anomaly) {
  std::lock_guard<std::mutex> lock(processingMutex);
  if (isLearnFlow && flow_cur_anomaly != anomaly)
    resetFlowBoundary();
  flow_cur_anomaly = anomaly;
}

void PacksReceiver::reportCaptureFailure(const QString &message) {
  {
    std::lock_guard<std::mutex> lock(outputMutex);
    if (captureFailure == message)
      return;
    captureFailure = message;
  }
  qWarning().noquote() << message;
  emit captureFailed(message);
}

void PacksReceiver::clearCaptureFailure() {
  {
    std::lock_guard<std::mutex> lock(outputMutex);
    if (captureFailure.isEmpty())
      return;
    captureFailure.clear();
  }
  emit captureRecovered();
}

QString PacksReceiver::captureError() {
  std::lock_guard<std::mutex> lock(outputMutex);
  return captureFailure;
}

TrainingParameters PacksReceiver::trainingParameters() const {
  std::lock_guard<std::mutex> lock(processingMutex);
  return training;
}

int PacksReceiver::sampleReferenceWindow() const {
  std::lock_guard<std::mutex> lock(processingMutex);
  return flowState.referenceWindow > 0 ? flowState.referenceWindow : flow_packs_max_count;
}

QString PacksReceiver::flowModelError() const {
  std::lock_guard<std::mutex> lock(processingMutex);
  return flowState.error;
}

std::shared_ptr<const SelfOrganizedMap> PacksReceiver::flowModel() const {
  std::lock_guard<std::mutex> lock(processingMutex);
  return flowState.map;
}

void PacksReceiver::applySettings(int depth, int window, const TrainingParameters &parameters) {
  const int count = std::clamp(window, minimumFlowWindow, SampleSom::maximumWindow);
  bool rebuild;
  {
    std::lock_guard<std::mutex> lock(processingMutex);
    rebuild = !flowState.error.isEmpty() || training.somIterations != parameters.somIterations ||
              training.somRadius != parameters.somRadius || training.somRate != parameters.somRate ||
              (flow_packs_max_count != count && flowState.referenceWindow == 0);
  }
  std::optional<PreparedFlowModel> model;
  if (rebuild)
    model = FlowModelState::prepare(count, parameters);

  std::lock_guard<std::mutex> lock(processingMutex);
  if (flow_packs_max_count != count)
    resetFlowBoundary();
  states_count = std::clamp(depth, 2, 6);
  flow_packs_max_count = count;
  training = parameters;
  for (auto &predictor : tcpModels.predictors)
    predictor.setRetrainCoefficient(training.tcpFeedback);
  if (model && installFlowModel(std::move(*model)))
    resetFlowBoundary();
}

quint64 PacksReceiver::currentFlowModelVersion() {
  std::lock_guard<std::mutex> lock(processingMutex);
  return flowState.version;
}

void PacksReceiver::reloadFlowModel() {
  TrainingParameters parameters;
  int window;
  {
    std::lock_guard<std::mutex> lock(processingMutex);
    parameters = training;
    window = flow_packs_max_count;
  }
  auto model = FlowModelState::prepare(window, parameters);
  std::lock_guard<std::mutex> lock(processingMutex);
  if (installFlowModel(std::move(model)))
    resetFlowBoundary();
}

PacksReceiver::PreparedFlowModel
PacksReceiver::FlowModelState::prepare(int window, const TrainingParameters &parameters) {
  PreparedFlowModel result{nullptr, {}, 0, 9};
  auto loaded = SampleSom::loadFromFile(AdsPaths::file("flow.samples"), &result.error, &result.referenceWindow);
  std::vector<std::unique_ptr<SampleSom>> samples;
  samples.reserve(loaded.size());
  for (auto *sample : loaded)
    samples.emplace_back(sample);
  if (!loaded.isEmpty()) {
    result.dimension = loaded.first()->getDimension();
    if (result.dimension != 8 && result.dimension != 9) {
      result.error = "flow.samples: expected eight or nine features";
      result.dimension = 9;
    }
  }
  const int reference = result.referenceWindow > 0 ? result.referenceWindow : window;
  result.map = std::make_unique<SelfOrganizedMap>(15, 15, result.dimension, parameters.somIterations,
      parameters.somRadius, 1., parameters.somRate, SelfOrganizedMap::flowScales(result.dimension, reference));
  if (result.error.isEmpty())
    result.map->learn(&loaded);
  else
    result.referenceWindow = window;
  return result;
}

bool PacksReceiver::FlowModelState::install(PreparedFlowModel model) {
  error = std::move(model.error);
  if (!error.isEmpty() && trained)
    return false;
  map = std::move(model.map);
  trained = error.isEmpty();
  referenceWindow = model.referenceWindow;
  dimension = model.dimension;
  ++version;
  return true;
}

bool PacksReceiver::installFlowModel(PreparedFlowModel model) {
  if (!flowState.install(std::move(model)))
    return false;
  // Queued scores may still generate rules when the window reads them.
  std::lock_guard<std::mutex> lock(anomalyMutex);
  anomalyQueueFlow = {};
  return true;
}

QList<SampleSom *> PacksReceiver::getFlowLearningSamplesFromQueue() {
  std::lock_guard<std::mutex> lock(processingMutex);
  QList<SampleSom *> samples;
  samples.swap(flow_learning_samples);
  return samples;
}

unsigned PacksReceiver::droppedFlowLearningSamples() const {
  std::lock_guard<std::mutex> lock(processingMutex);
  return missedFlowLearningSamples;
}

void PacksReceiver::clearFlowLearningSamples() {
  std::lock_guard<std::mutex> lock(processingMutex);
  qDeleteAll(flow_learning_samples);
  flow_learning_samples.clear();
}

void PacksReceiver::clearLearningStrings() {
  std::lock_guard<std::mutex> lock(processingMutex);
  if (!isLearnTcp) {
    completedSequences.clear();
    tcpLearningBytes = 0;
    for (auto &entry : connections_tcp)
      entry.second.learningString.clear();
  }
}

void PacksReceiver::setFlowPacksMaxCount(int max) {
  std::lock_guard<std::mutex> lock(processingMutex);
  if (max != flow_packs_max_count && max > 0 && max <= SampleSom::maximumWindow) {
    flow_packs_max_count = max;
    resetFlowBoundary();
  }
}

bool PacksReceiver::retrainPredictor(const QByteArray &sequence, int predictor, const QByteArray &context) {
  if (predictor < 1 || predictor > static_cast<int>(tcpModels.predictors.size()) || sequence.isEmpty() ||
      sequence.size() > maximumRecordedTcpStates || context.size() > maximumRecordedTcpStates ||
      !validTcpStates(sequence) || !validTcpStates(context))
    return false;
  QString currentEpoch;
  double coefficient;
  {
    std::lock_guard<std::mutex> lock(processingMutex);
    if (!tcpModels.predictors[predictor - 1].root)
      return false;
    currentEpoch = tcpModels.feedbackEpochs[predictor - 1];
    coefficient = training.tcpFeedback;
  }
  const auto name = QString::fromLatin1(predictorNames[predictor - 1]);
  const auto samples = AdsPaths::file(name + ".samples");
  QLockFile sampleLock(samples + ".lock");
  if (!sampleLock.tryLock(0) || tcpTrainingEpoch(samples) != currentEpoch)
    return false;
  const auto path = AdsPaths::file(name + ".feedback");
  const auto epoch = currentEpoch.isEmpty() ? QByteArray("-") : currentEpoch.toLatin1();
  const auto prefix = context.isEmpty() ? QByteArray("-") : context.toHex();
  const auto record = epoch + ' ' + QByteArray::number(coefficient, 'g', 17) + ' ' + prefix + ' ' + sequence.toHex() + '\n';
  QString error;
  if (!appendTcpFeedback(path, record, error)) {
    qWarning() << "Could not save TCP feedback" << path << error;
    return false;
  }
  const auto history = context + sequence;
  std::lock_guard<std::mutex> lock(processingMutex);
  auto &model = tcpModels.predictors[predictor - 1];
  model.setRetrainCoefficient(coefficient);
  model.retrainForSeq(std::string_view(history.constData(), history.size()), context.size());
  model.setRetrainCoefficient(training.tcpFeedback);
  return true;
}
