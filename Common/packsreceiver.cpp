/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Staroletov, Chudov
 */

#include "packsreceiver.h"

#include <QSettings>
#include <algorithm>
#include <chrono>
#include <cstring>
#include <iterator>

namespace {
constexpr int frameSize = ADS_FRAME_BYTES;
constexpr int blockSize = 4096;
constexpr int maxPacketSize = ADS_CAPTURE_BYTES;
constexpr double tcpFloor = .0001;
static_assert(sizeof(NewPacketHeader) + maxPacketSize + sizeof(AdsCaptureInfo) <= frameSize,
              "Ring payload overlaps the trailer");
constexpr int frameFree = 0;
constexpr int frameReady = 1;
constexpr int frameInUse = 2;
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
  switch (protocol) {
  case LEARN_HTTP:
    return first == 80 || second == 80 || first == 8080 || second == 8080;
  case LEARN_FTP:
    return first == 20 || second == 20 || first == 21 || second == 21;
  case LEARN_HTTPS:
    return first == 443 || second == 443;
  case LEARN_SSH:
    return first == 22 || second == 22;
  case LEARN_TELNET:
    return first == 23 || second == 23;
  case LEARN_ALL:
    return true;
  default:
    return false;
  }
}
} // namespace

PacksReceiver::PacksReceiver() {
  loadSettings();
  initPredictors();
  initSOM();
}

PacksReceiver::~PacksReceiver() {
  stop();
  qDeleteAll(flow_learning_samples);
}

void PacksReceiver::run() {
  ConfigReader config("./readerd.conf");
  if (!config.isOk()) {
    reportCaptureFailure("Cannot read readerd.conf");
    return;
  }

  bufferLength = config.getGlobalProperty("max_buffer_memory", 40 * 1024 * 1024);
  mmapBufSize = config.getGlobalProperty("sniffer_memory_map_size", 0);
  delay = std::max(1, config.getGlobalProperty("buffer_delay", 100));
  if (bufferLength < maxPacketSize || mmapBufSize < blockSize) {
    reportCaptureFailure("Invalid packet buffer configuration in readerd.conf");
    return;
  }

  if (config.getGlobalProperty("logging", "on") == "on")
    ownedLogger.reset(new PrintfLogger());
  else
    ownedLogger.reset(new NullLogger());
  logger = ownedLogger.get();

  outputThread.reset(new OutputThread(this));
  kernelReaderThread.reset(new KernelDataReaderThread(this));
  outputThread->start();
  kernelReaderThread->start();
}

void PacksReceiver::stop() {
  {
    std::lock_guard<std::mutex> lock(outputMutex);
    stopping = true;
  }
  outputReady.notify_all();
  stopRequested.notify_all();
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
    for (auto &entry : connections_tcp)
      entry.second.learningString.clear();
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
  isLearnFlow = enabled;
}

bool PacksReceiver::getIsLearnFlow() {
  std::lock_guard<std::mutex> lock(processingMutex);
  return isLearnFlow;
}

void PacksReceiver::archive(Connection &connection) {
  if (!connection.learningString.isEmpty())
    completedSequences.append(std::move(connection.learningString));
}

void PacksReceiver::OutputThread::Attribution::observe(const FlowRuleTarget &packet) {
  if (!seen) {
    target = packet;
    seen = true;
  } else if (target.source != packet.source || target.destination != packet.destination ||
             target.direction != packet.direction) {
    mixed = true;
  }
}

void PacksReceiver::OutputThread::processing_packet(const char *data, int len, AdsCaptureInfo info,
                                                   Clock::time_point now) {
  iphdr ip{};
  if (len < static_cast<int>(sizeof(ip)))
    return;
  std::memcpy(&ip, data, sizeof(ip));
  const int ipLength = ip.ihl * 4;
  const int wireLength = ntohs(ip.tot_len);
  if (ip.version != 4 || ipLength < static_cast<int>(sizeof(ip)) || ipLength > len ||
      wireLength < ipLength || (wireLength > len &&
          (len != maxPacketSize || info.wire_length != static_cast<unsigned>(wireLength))))
    return;
  if (!(isIpFromLAN(ip.daddr) || isIpFromLAN(ip.saddr)))
    return;

  const int transportLength = std::min(wireLength, len) - ipLength;
  const bool laterFragment = (ntohs(ip.frag_off) & 0x1fff) != 0;
  tcphdr tcp{};
  unsigned srcPort = 0, destPort = 0, proto;
  if (ip.protocol == IPPROTO_TCP) {
    if (laterFragment || transportLength < static_cast<int>(sizeof(tcp)))
      return;
    std::memcpy(&tcp, data + ipLength, sizeof(tcp));
    if (tcp.doff * 4 < static_cast<int>(sizeof(tcp)) || tcp.doff * 4 > transportLength)
      return;
    srcPort = ntohs(tcp.source);
    destPort = ntohs(tcp.dest);
    proto = 1;
  } else if (ip.protocol == IPPROTO_UDP) {
    udphdr udp{};
    if (laterFragment || transportLength < static_cast<int>(sizeof(udp)))
      return;
    std::memcpy(&udp, data + ipLength, sizeof(udp));
    srcPort = ntohs(udp.source);
    destPort = ntohs(udp.dest);
    proto = 2;
  } else if (ip.protocol == IPPROTO_ICMP) {
    proto = 3;
  } else {
    return;
  }

  std::lock_guard<std::mutex> lock(receiver->processingMutex);
  ++flow_cur_count;
  sources.insert(ip.saddr);
  flow_size += wireLength;
  if (wireLength < 80)
    ++flow_little_count;
  else if (wireLength > 2000)
    ++flow_big_count;
  const unsigned direction = info.direction <= 2 ? info.direction : 0;
  attribution[proto].observe({direction, ip.saddr, ip.daddr, proto});

  // Expire idle sessions even during intervals with only UDP/ICMP traffic.
  auto &connections = receiver->connections_tcp;
  if (now >= nextExpiry) {
    for (auto it = connections.begin(); it != connections.end();) {
      if (now - it->second.lastSeen >= std::chrono::minutes(5)) {
        finishTcpSession(it->first);
        receiver->archive(it->second);
        it = connections.erase(it);
      } else {
        ++it;
      }
    }
    nextExpiry = now + std::chrono::minutes(1);
  }
  Endpoint source(ip.saddr, srcPort), destination(ip.daddr, destPort);
  const ConnectionKey key = std::minmax(source, destination);
  if (proto == 1) {
    std::ostringstream trace;
    processTcp(ip, tcp, key, direction, now, trace);
    if (receiver->logger)
      receiver->logger->log(trace.str());
  } else if (proto == 2) {
    ++udpActivity[key];
    ++flow_udp_count;
  } else {
    ++flow_icmp_count;
  }
  if (flow_cur_count >= receiver->flow_packs_max_count)
    finishFlowWindow();
}

void PacksReceiver::OutputThread::finishTcpSession(const ConnectionKey &key) {
  const auto current = tcpActivity.find(key);
  if (current != tcpActivity.end()) {
    closedTcpActivity.push_back(current->second);
    tcpActivity.erase(current);
  }
}

void PacksReceiver::OutputThread::processTcp(const iphdr &ip, const tcphdr &tcp,
    const ConnectionKey &key, unsigned direction, Clock::time_point now, std::ostringstream &trace) {
  auto &connections = receiver->connections_tcp;
  auto it = connections.find(key);
  const int srcPort = ntohs(tcp.source), destPort = ntohs(tcp.dest);
  const bool first = key.first == Endpoint(ip.saddr, srcPort);
  const bool opening = tcp.syn && !tcp.ack;
  if (it != connections.end()) {
    const auto &old = it->second;
    if (now - old.lastSeen >= std::chrono::minutes(5) ||
        (opening && (!old.sawSyn || old.finMask || old.initialSequence != tcp.seq ||
                     old.originIsFirst != first))) {
      finishTcpSession(key);
      receiver->archive(it->second);
      connections.erase(it);
      it = connections.end();
    }
  }
  if (it == connections.end()) {
    it = connections.emplace(key, Connection{}).first;
    ++flow_new_tcp_conn_count;
  }
  ++tcpActivity[key];
  auto &connection = it->second;
  connection.lastSeen = now;
  if (opening) {
    connection.sawSyn = true;
    connection.initialSequence = tcp.seq;
    connection.originIsFirst = first;
  }
  const char state = '0' + tcp.syn + 2 * tcp.ack + 4 * tcp.psh + 8 * tcp.rst +
                     16 * tcp.urg + 32 * tcp.fin;
  connection.states.append(state);
  connection.states = connection.states.right(receiver->states_count);
  trace << "states: " << connection.states.constData();
  if (receiver->isLearnTcp) {
    if (canLearnTcp(receiver->learnedProtocol, destPort, srcPort))
      connection.learningString.append(state);
  } else {
    const int predictor = predictorFor(srcPort, destPort);
    auto &model = receiver->predictors[predictor - 1];
    if (model.root) {
      // The GUI threshold is on a 0..100 scale. A full window of floor-probability
      // states is 100; a partially populated window contributes only observed states.
      const double maximum = -std::log(tcpFloor) * receiver->states_count;
      const double score = std::min(100., 100. * model.logEval(connection.states.data()) / maximum);
      trace << " " << predictorNames[predictor - 1] << " score=" << score;
      std::lock_guard<std::mutex> queueLock(receiver->anomalyMutex);
      receiver->anomalyQueueTcp.push({ip.saddr, ip.daddr, srcPort, destPort, _TCP,
                                    score, predictor, connection.states, direction});
    }
  }
  if (tcp.fin)
    connection.finMask |= first ? 1u : 2u;
  if (tcp.rst || (connection.finMask == 3 && tcp.ack && !tcp.fin)) {
    finishTcpSession(key);
    receiver->archive(connection);
    connections.erase(it);
  }
}

std::unique_ptr<SampleSom> makeFlowSample(const AnomalyNodeFlow &flow) {
  std::unique_ptr<SampleSom> sample(new SampleSom(8));
  const double scale = flow.referenceWindow > 0 && flow.packetCount > 0
      ? static_cast<double>(flow.referenceWindow) / flow.packetCount : 1.;
  sample->setAnomaly(flow.anomaly);
  sample->setKoeff(0, flow.flow_size_average);
  sample->setKoeff(1, scale * flow.flow_diff_ip_src_count);
  sample->setKoeff(2, flow.flow_icmp_count);
  sample->setKoeff(3, flow.flow_low_active_conn_count);
  sample->setKoeff(4, scale * flow.flow_new_tcp_conn_count);
  sample->setKoeff(5, flow.flow_udp_count);
  sample->setKoeff(6, scale * flow.flow_little_count);
  sample->setKoeff(7, scale * flow.flow_big_count);

  return sample;
}

void PacksReceiver::OutputThread::finishFlowWindow() {
  const auto isLow = [this](int count) { return count < receiver->flow_min_count_packs_in_conn; };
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
  flow.referenceWindow = receiver->referenceWindow;
  unsigned proto = 0;
  if (100 * flow_icmp_count > 70 * flow_cur_count)
    proto = 3;
  else if (100 * flow_udp_count > 70 * flow_cur_count)
    proto = 2;
  else if (100 * flow_new_tcp_conn_count > 30 * flow_cur_count)
    proto = 1;
  if (attribution[proto].seen && !attribution[proto].mixed)
    flow.target = attribution[proto].target;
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

  auto sample = makeFlowSample(flow);
  if (receiver->isLearnFlow) {
    sample->setAnomaly(receiver->flow_cur_anomaly);
    receiver->flow_learning_samples.append(sample.release());
  } else if (receiver->trainingError.isEmpty()) {
    auto &map = *receiver->som;
    flow.winner = map.recognize(sample.get());
    if (flow.winner >= 0) {
      flow.anomaly = map.getNeuron(flow.winner / map.getM(), flow.winner % map.getM())->getAnomaly();
      std::lock_guard<std::mutex> queueLock(receiver->anomalyMutex);
      receiver->anomalyQueueFlow.push(flow);
    }
  }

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
    receiver->outputReady.wait(lock, [this] {
      return receiver->stopping || !receiver->outputQueue.empty();
    });
    if (receiver->stopping)
      return;

    auto packet = std::move(receiver->outputQueue.front());
    receiver->outputQueue.pop();
    receiver->queuedBytes -= packet.bytes.size();
    lock.unlock();
    processing_packet(packet.bytes.data(), static_cast<int>(packet.bytes.size()), packet.info);
    lock.lock();
  }
}

void PacksReceiver::KernelDataReaderThread::run() {
  const long mappedSize = receiver->mmapBufSize / blockSize * blockSize;
  const int frameCount = static_cast<int>(mappedSize / frameSize);
  const int fd = open("/dev/ads_sniff_mmap", O_RDWR | O_SYNC);
  if (fd < 0) {
    receiver->reportCaptureFailure(QString("open /dev/ads_sniff_mmap: %1").arg(strerror(errno)));
    return;
  }

  void *address = mmap(nullptr, mappedSize, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  const int mapError = errno;
  close(fd);
  if (address == MAP_FAILED) {
    receiver->reportCaptureFailure(QString("mmap /dev/ads_sniff_mmap: %1").arg(strerror(mapError)));
    return;
  }

  const auto unmap = [mappedSize](char *data) { munmap(data, mappedSize); };
  std::unique_ptr<char, decltype(unmap)> mapping(static_cast<char *>(address), unmap);
  auto *cursor = reinterpret_cast<int *>(mapping.get());
  int last = 0;
  while (!receiver->stopping) {
    const int head = __atomic_load_n(cursor, __ATOMIC_ACQUIRE);
    if (head > 0 && head < frameCount) {
      auto *headFrame = reinterpret_cast<NewPacketHeader *>(mapping.get() + head * frameSize);
      if (last != head || __atomic_load_n(&headFrame->flagReady, __ATOMIC_ACQUIRE) == frameReady) {
        int index = last;
        do {
          index = index + 1 == frameCount ? 1 : index + 1;
          auto *frame = reinterpret_cast<NewPacketHeader *>(mapping.get() + index * frameSize);
          int expected = frameReady;
          if (!__atomic_compare_exchange_n(&frame->flagReady, &expected, frameInUse,
                                           false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
            continue;

          const int size = frame->size;
          if (size >= static_cast<int>(sizeof(iphdr)) && size <= maxPacketSize) {
            const char *payload = reinterpret_cast<const char *>(frame + 1);
            {
              std::lock_guard<std::mutex> lock(receiver->outputMutex);
              if (receiver->queuedBytes + size <= static_cast<size_t>(receiver->bufferLength)) {
                AdsCaptureInfo info{};
                std::memcpy(&info, reinterpret_cast<const char *>(frame) + frameSize - sizeof(info),
                            sizeof(info));
                receiver->outputQueue.push({std::vector<char>(payload, payload + size), info});
                receiver->queuedBytes += size;
              }
            }
            receiver->outputReady.notify_one();
          }
          __atomic_store_n(&frame->flagReady, frameFree, __ATOMIC_RELEASE);
        } while (index != head && !receiver->stopping);
        last = head;
      }
    }
    std::unique_lock<std::mutex> lock(receiver->outputMutex);
    receiver->stopRequested.wait_for(lock, std::chrono::milliseconds(receiver->delay),
                                     [this] { return receiver->stopping.load(); });
  }
}

QList<QByteArray> PacksReceiver::getLearningStrings(int protocol, int *maxLength) {
  std::lock_guard<std::mutex> lock(processingMutex);
  QList<QByteArray> sequences;
  *maxLength = 0;
  if (!isLearnTcp && protocol == learnedProtocol) {
    sequences = completedSequences;
    for (const auto &entry : connections_tcp) {
      if (!entry.second.learningString.isEmpty())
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

void PacksReceiver::loadSettings() {
  QSettings settings("ads.settings", QSettings::IniFormat);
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
  readInt("som_iterations", training.somIterations, 20, 1000);
  readInt("som_radius", training.somRadius, 1, 99);
  const auto readDouble = [&settings](const char *key, double &value, double low, double high) {
    bool ok = false;
    const double input = settings.value(key).toDouble(&ok);
    if (ok && input >= low && input <= high)
      value = input;
  };
  readDouble("tcp_feedback", training.tcpFeedback, 0., 99.99);
  readDouble("som_rate", training.somRate, .01, 1.);
  readInt("tcp_anomaly_depth", states_count, 2, 6);
  readInt("tcp_anomaly_limit", tcp_anomaly_limit, 10, 100);
  readInt("tcp_drop_ports", tcp_drop_ports, 1, 3);
  readBool("tcp_generate_rules", tcp_generate_rules);
  readInt("flow_packs_max_count", flow_packs_max_count, 20, 200);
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

void PacksReceiver::initPredictors() {
  for (size_t index = 0; index < predictorNames.size(); ++index) {
    const QString name = QString::fromLatin1(predictorNames[index]);
    Samples samples;
    const int count = samples.loadFromFile((name + ".samples").toLocal8Bit().constData());
    if (count <= 0) {
      qWarning() << "No training sequences for TCP model" << name;
      continue;
    }

    auto &predictor = predictors[index];
    predictor.init(256, .0001, 0., tcpFloor, 1.05, 6, training.tcpFeedback);
    predictor.setName(name);
    predictor.learn(&samples);
    for (int sample = 0; sample < samples.numOfSamples(); ++sample)
      delete[] samples.getSample(sample);
  }
}

bool PacksReceiver::OutputThread::isIpFromLAN(unsigned int ip) {
  const unsigned address = ntohl(ip);
  return (address >> 24) == 10 || (address >> 8) == 0x7f0000 ||
         (address >> 20) == 0xac1 || (address >> 16) == 0xc0a8;
}

void PacksReceiver::setCurFlowAnomaly(double anomaly) {
  std::lock_guard<std::mutex> lock(processingMutex);
  flow_cur_anomaly = anomaly;
}

void PacksReceiver::reportCaptureFailure(const QString &message) {
  {
    std::lock_guard<std::mutex> lock(outputMutex);
    captureFailure = message;
  }
  qWarning().noquote() << message;
  emit captureFailed(message);
}

QString PacksReceiver::captureError() {
  std::lock_guard<std::mutex> lock(outputMutex);
  return captureFailure;
}

void PacksReceiver::applySettings(int depth, int window, const TrainingParameters &parameters) {
  std::lock_guard<std::mutex> lock(processingMutex);
  states_count = std::max(2, std::min(6, depth));
  flow_packs_max_count = std::max(1, std::min(200, window));
  const bool rebuild = training.somIterations != parameters.somIterations ||
                       training.somRadius != parameters.somRadius || training.somRate != parameters.somRate;
  training = parameters;
  for (auto &predictor : predictors)
    predictor.setRetrainCoefficient(training.tcpFeedback);
  if (rebuild)
    initSOM();
}

void PacksReceiver::correctFlowSample(SampleSom &sample) {
  std::lock_guard<std::mutex> lock(processingMutex);
  const int winner = som->recognize(&sample);
  if (winner >= 0) {
    auto *neuron = som->getNeuron(winner / som->getM(), winner % som->getM());
    neuron->setAnomaly(neuron->getAnomaly() * (1. - training.somRate));
  }
}

void PacksReceiver::initSOM() {
  som.reset(new SelfOrganizedMap(15, 15, flow_som_dimension, training.somIterations,
                                 training.somRadius, 5, 15, training.somRate));
  auto samples = SampleSom::loadFromFile("./flow.samples", &trainingError, &referenceWindow);
  if (!samples.isEmpty() && samples.first()->getDimension() != flow_som_dimension)
    trainingError = "flow.samples: expected eight features";
  if (trainingError.isEmpty())
    som->learn(&samples);
  else
    referenceWindow = flow_packs_max_count;
  qDeleteAll(samples);
}

QList<SampleSom *> PacksReceiver::getFlowLearningSamplesFromQueue() {
  std::lock_guard<std::mutex> lock(processingMutex);
  QList<SampleSom *> samples;
  samples.swap(flow_learning_samples);
  return samples;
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
    for (auto &entry : connections_tcp)
      entry.second.learningString.clear();
  }
}

void PacksReceiver::setFlowPacksMaxCount(int max) {
  std::lock_guard<std::mutex> lock(processingMutex);
  if (max > 0 && max <= 200)
    flow_packs_max_count = max;
}

void PacksReceiver::retrainPredictor(const QByteArray &sequence, int predictor) {
  std::lock_guard<std::mutex> lock(processingMutex);
  if (predictor >= 1 && predictor <= static_cast<int>(predictors.size())) {
    QByteArray states = sequence;
    predictors[predictor - 1].retrainForSeq(states.data());
  }
}
