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
constexpr int frameSize = 2048;
constexpr int blockSize = 4096;
constexpr int maxPacketSize = 2000;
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

PacksReceiver::PacksReceiver() : my_ip(inet_addr("192.168.64.3")) {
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
  if (!config.isOk())
    return;

  bufferLength = config.getGlobalProperty("max_buffer_memory", 40 * 1024 * 1024);
  mmapBufSize = config.getGlobalProperty("sniffer_memory_map_size", 0);
  delay = std::max(1, config.getGlobalProperty("buffer_delay", 100));
  if (bufferLength < maxPacketSize || mmapBufSize < blockSize) {
    qWarning() << "Invalid packet buffer configuration";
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
    for (auto &connection : connections_tcp)
      connection.learningString.clear();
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

void PacksReceiver::OutputThread::processing_packet(const char *data, int len) {
  iphdr ip{};
  if (len < static_cast<int>(sizeof(ip)))
    return;
  std::memcpy(&ip, data, sizeof(ip));
  const int ipLength = ip.ihl * 4;
  const int totalLength = ntohs(ip.tot_len);
  if (ip.version != 4 || ipLength < static_cast<int>(sizeof(ip)) ||
      totalLength < ipLength || totalLength > len)
    return;
  len = totalLength;

  if (!(isIpFromLAN(ip.daddr) || isIpFromLAN(ip.saddr)))
    return;

  int srcPort = 0;
  int destPort = 0;
  char state = 0;
  std::ostringstream trace;
  std::vector<Connection> *connections;
  const int transportLength = len - ipLength;
  const bool laterFragment = (ntohs(ip.frag_off) & 0x1fff) != 0;

  if (ip.protocol == IPPROTO_TCP) {
    tcphdr tcp{};
    if (laterFragment || transportLength < static_cast<int>(sizeof(tcp)))
      return;
    std::memcpy(&tcp, data + ipLength, sizeof(tcp));
    if (tcp.doff * 4 < static_cast<int>(sizeof(tcp)) || tcp.doff * 4 > transportLength)
      return;
    srcPort = ntohs(tcp.source);
    destPort = ntohs(tcp.dest);
    trace << "ack=" << tcp.ack << " syn=" << tcp.syn << " fin=" << tcp.fin
          << " psh=" << tcp.psh << " urg=" << tcp.urg << " rst=" << tcp.rst << '\n';
    state = '0' + tcp.syn + 2 * tcp.ack + 4 * tcp.psh + 8 * tcp.rst +
            16 * tcp.urg + 32 * tcp.fin;
    connections = &receiver->connections_tcp;
  } else if (ip.protocol == IPPROTO_UDP) {
    udphdr udp{};
    if (laterFragment || transportLength < static_cast<int>(sizeof(udp)))
      return;
    std::memcpy(&udp, data + ipLength, sizeof(udp));
    srcPort = ntohs(udp.source);
    destPort = ntohs(udp.dest);
    connections = &receiver->connections_udp;
    ++flow_udp_count;
  } else if (ip.protocol == IPPROTO_ICMP) {
    connections = &receiver->connections_icmp;
    ++flow_icmp_count;
  } else {
    return;
  }

  ++flow_cur_count;
  flow_size += len;
  if (len < 80)
    ++flow_little_count;
  else if (len > 2000)
    ++flow_big_count;

  std::lock_guard<std::mutex> lock(receiver->processingMutex);
  bool knownSource = false;
  auto existing = connections->end();
  for (auto it = connections->begin(); it != connections->end(); ++it) {
    const auto &connection = *it;
    if (ip.daddr == receiver->my_ip && connection.ipSrc == ip.saddr)
      knownSource = true;
    if ((connection.ipSrc == ip.saddr && connection.ipDest == ip.daddr &&
         connection.portSrc == static_cast<unsigned>(srcPort) &&
         connection.portDest == static_cast<unsigned>(destPort)) ||
        (connection.ipSrc == ip.daddr && connection.ipDest == ip.saddr &&
         connection.portSrc == static_cast<unsigned>(destPort) &&
         connection.portDest == static_cast<unsigned>(srcPort))) {
      existing = it;
      break;
    }
  }

  if (!knownSource)
    ++flow_diff_ip_src_count;
  if (existing == connections->end()) {
    connections->push_back({ip.saddr, ip.daddr, static_cast<unsigned>(srcPort),
                            static_cast<unsigned>(destPort), 1, {}, {}});
    existing = std::prev(connections->end());
    if (ip.protocol == IPPROTO_TCP)
      ++flow_new_tcp_conn_count;
  } else {
    ++existing->packetCount;
  }

  if (ip.protocol == IPPROTO_TCP) {
    auto &connection = *existing;
    if (connection.states.size() >= receiver->states_count)
      connection.states.remove(0, 1);
    connection.states.append(state);
    trace << "states: " << connection.states.constData();
    if (receiver->isLearnTcp) {
      if (canLearnTcp(receiver->learnedProtocol, destPort, srcPort))
        connection.learningString.append(state);
    } else {
      const int predictor = predictorFor(srcPort, destPort);
      auto &model = receiver->predictors[predictor - 1];
      if (model.root) {
        const double score = model.logEval(connection.states.data());
        trace << "     " << predictorNames[predictor - 1] << "_logEval = " << score;
        std::lock_guard<std::mutex> queueLock(receiver->anomalyMutex);
        receiver->anomalyQueueTcp.push({
            connection.ipSrc, connection.ipDest, static_cast<int>(connection.portSrc),
            static_cast<int>(connection.portDest), _TCP, score, predictor,
            connection.states});
      }
    }
  }

  if (flow_cur_count >= receiver->flow_packs_max_count)
    finishFlowWindow();
  if (receiver->logger && trace.tellp() > 0)
    receiver->logger->log(trace.str());
}

void PacksReceiver::OutputThread::finishFlowWindow() {
  int lowActivity = 0;
  const size_t connectionCount =
      receiver->connections_tcp.size() + receiver->connections_udp.size();
  for (auto *connections : {&receiver->connections_tcp, &receiver->connections_udp}) {
    for (auto &connection : *connections) {
      if (connection.packetCount < receiver->flow_min_count_packs_in_conn)
        ++lowActivity;
      connection.packetCount = 0;
    }
  }

  AnomalyNodeFlow flow{};
  flow.flow_size_average = static_cast<double>(flow_size) / flow_cur_count;
  flow.flow_diff_ip_src_count = flow_diff_ip_src_count;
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

  std::unique_ptr<SampleSom> sample(new SampleSom(flow_som_dimension));
  sample->setKoeff(0, flow.flow_size_average);
  sample->setKoeff(1, flow.flow_diff_ip_src_count);
  sample->setKoeff(2, flow.flow_icmp_count);
  sample->setKoeff(3, flow.flow_low_active_conn_count);
  sample->setKoeff(4, flow.flow_new_tcp_conn_count);
  sample->setKoeff(5, flow.flow_udp_count);
  sample->setKoeff(6, flow.flow_little_count);
  sample->setKoeff(7, flow.flow_big_count);

  if (receiver->isLearnFlow) {
    sample->setAnomaly(receiver->flow_cur_anomaly);
    receiver->flow_learning_samples.append(sample.release());
  } else {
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
  flow_diff_ip_src_count = 0;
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
    receiver->queuedBytes -= packet.size();
    lock.unlock();
    processing_packet(packet.data(), static_cast<int>(packet.size()));
    lock.lock();
  }
}

void PacksReceiver::KernelDataReaderThread::run() {
  const long mappedSize = receiver->mmapBufSize / blockSize * blockSize;
  const int frameCount = static_cast<int>(mappedSize / frameSize);
  const int fd = open("/dev/ads_sniff_mmap", O_RDWR | O_SYNC);
  if (fd < 0)
    return;

  void *address = mmap(nullptr, mappedSize, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  close(fd);
  if (address == MAP_FAILED)
    return;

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
                receiver->outputQueue.emplace(payload, payload + size);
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
    for (const auto &connection : connections_tcp) {
      if (!connection.learningString.isEmpty()) {
        sequences.append(connection.learningString);
        *maxLength = std::max(*maxLength, static_cast<int>(connection.learningString.size()));
      }
    }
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
    predictor.init(256, .0001, 0., .0001, 1.05, count, 2.);
    predictor.setName(name);
    predictor.learn(&samples);
    for (int sample = 0; sample < samples.numOfSamples(); ++sample)
      delete[] samples.getSample(sample);
  }
}

bool PacksReceiver::OutputThread::isIpFromLAN(unsigned int ip) {
  bool res = false;
  // stringstream os;

  int bit1, bit2, bit3, bit4;

  bit1 = 255 & ip;
  bit2 = (0xff00 & ip) >> 8;
  bit3 = (0xff0000 & ip) >> 16;
  bit4 = (0xff000000 & ip) >> 24;
  (void)bit4;

  if ((bit1 == 10) || ((bit1 == 127) && (bit2 == 0) && (bit3 == 0)) ||
      ((bit1 == 172) && ((bit2 >= 16) && (bit2 <= 31))) ||
      ((bit1 == 192) && (bit2 == 168)))
    res = true;
  return res;
}

void PacksReceiver::setCurFlowAnomaly(double anomaly) {
  std::lock_guard<std::mutex> lock(processingMutex);
  flow_cur_anomaly = anomaly;
}

void PacksReceiver::initSOM() {
  som.reset(new SelfOrganizedMap(15, 15, flow_som_dimension, 150, 4, 5, 15, .1));
  auto samples = SampleSom::loadFromFile("./flow.samples");
  som->learn(&samples);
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
    for (auto &connection : connections_tcp)
      connection.learningString.clear();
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
