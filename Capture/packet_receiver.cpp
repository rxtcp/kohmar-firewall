/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Staroletov, Chudov
 */

#include "packet_receiver_impl.h"
#include "../Runtime/data/ads_paths.h"
#include "flow_samples.h"
#include "ip_protocol_names.h"

#include <algorithm>
#include <chrono>
#include <cstring>

namespace {
constexpr int maxPacketSize = ADS_CAPTURE_BYTES;
struct CapturedIpv4Packet {
  iphdr ip{};
  tcphdr tcp{};
  unsigned wireLength = 0;
  unsigned sourcePort = 0;
  unsigned destinationPort = 0;
  unsigned protocol = 0;
  unsigned tcpPayloadBytes = 0;
};

std::optional<CapturedIpv4Packet> readCapturedIpv4(const char *data, int len, unsigned reportedLength) {
  CapturedIpv4Packet packet;
  auto &ip = packet.ip;
  auto &tcp = packet.tcp;
  if (len < static_cast<int>(sizeof(ip)))
    return std::nullopt;
  std::memcpy(&ip, data, sizeof(ip));
  const int ipLength = ip.ihl * 4;
  auto &wireLength = packet.wireLength;
  wireLength = ntohs(ip.tot_len);
  if (wireLength == 0 && ip.protocol == IPPROTO_TCP && reportedLength > 65535)
    wireLength = reportedLength;
  if (ip.version != 4 || ipLength < static_cast<int>(sizeof(ip)) || ipLength > len ||
      wireLength < static_cast<unsigned>(ipLength) ||
      (wireLength > static_cast<unsigned>(len) && (len != maxPacketSize || reportedLength != wireLength)))
    return std::nullopt;

  const int transportLength = std::min(wireLength, static_cast<unsigned>(len)) - ipLength;
  if (ntohs(ip.frag_off) & 0x3fff)
    return std::nullopt; // Capture points normally see reassembled datagrams.
  if (ip.protocol == IPPROTO_TCP) {
    if (transportLength < static_cast<int>(sizeof(tcp)))
      return std::nullopt;
    std::memcpy(&tcp, data + ipLength, sizeof(tcp));
    if (tcp.doff * 4 < static_cast<int>(sizeof(tcp)) || tcp.doff * 4 > transportLength)
      return std::nullopt;
    packet.sourcePort = ntohs(tcp.source);
    packet.destinationPort = ntohs(tcp.dest);
    packet.protocol = 1;
    packet.tcpPayloadBytes = wireLength - ipLength - tcp.doff * 4;
  } else if (ip.protocol == IPPROTO_UDP) {
    udphdr udp{};
    if (transportLength < static_cast<int>(sizeof(udp)))
      return std::nullopt;
    std::memcpy(&udp, data + ipLength, sizeof(udp));
    const auto udpLength = ntohs(udp.len);
    if (udpLength < sizeof(udp) || unsigned(udpLength) > wireLength - ipLength)
      return std::nullopt;
    packet.sourcePort = ntohs(udp.source);
    packet.destinationPort = ntohs(udp.dest);
    packet.protocol = 2;
  } else if (ip.protocol == IPPROTO_ICMP) {
    if (transportLength < 8)
      return std::nullopt;
    packet.protocol = 3;
  }
  return packet;
}

FlowFeatures flowFeatures(const FlowObservation &flow) {
  const double scale = flow.referenceWindow > 0 && flow.packetCount > 0
                           ? static_cast<double>(flow.referenceWindow) / flow.packetCount
                           : 1.;
  return {{flow.flow_size_average, static_cast<double>(flow.flow_diff_ip_src_count), flow.flow_icmp_count,
           flow.flow_low_active_conn_count, scale * flow.flow_new_tcp_conn_count, flow.flow_udp_count,
           scale * flow.flow_little_count, scale * flow.flow_big_count, flow.packetsPerSecond},
          flow.dimension};
}

SomTrainingSample makeFlowSample(const FlowFeatures &features, double label) {
  SomTrainingSample sample(features.dimension);
  sample.setAnomaly(label);
  for (int i = 0; i < 8; ++i)
    sample.setCoefficient(i, features.values[i]);
  if (features.dimension == 9)
    sample.setCoefficient(8, features.values[8]);
  return sample;
}
} // namespace

QHash<QString, QString> PacketReceiver::Impl::resolveDataFiles(const AdsPaths &paths) {
  QStringList names{"ads.settings", "readerd.conf", "flow.samples"};
  for (const auto *protocol : TcpModels::names) {
    const auto name = QString::fromLatin1(protocol);
    for (const auto *suffix : {".samples", ".feedback"})
      names.append(name + QString::fromLatin1(suffix));
  }
  QHash<QString, QString> files;
  for (const auto &name : names)
    files.insert(name, paths.file(name));
  return files;
}

PacketReceiver::Impl::Impl(PacketReceiver &owner, DetectorScorers detectors, const AdsPaths &paths)
    : owner(owner), dataFiles(resolveDataFiles(paths)), scorers(std::move(detectors)) {
  QObject::connect(&capture, &CaptureTransport::failed, &owner, &PacketReceiver::captureFailed,
                   Qt::DirectConnection);
  QObject::connect(&capture, &CaptureTransport::recovered, &owner, &PacketReceiver::captureRecovered,
                   Qt::DirectConnection);
  loadSettings();
  tcpModels.load(dataFiles, training.tcpFeedback);
  installFlowModel(FlowModelState::prepare(dataFiles.value("flow.samples"), flow_packs_max_count, training));
}

PacketReceiver::Impl::~Impl() { stop(); }

const char *PacketReceiver::Impl::protocol_from_number(int n) { return ipProtocolName(n); }

void PacketReceiver::Impl::setIsLearnFlow(bool enabled) {
  std::lock_guard<std::mutex> lock(processingMutex);
  if (isLearnFlow != enabled) {
    isLearnFlow = enabled;
    if (enabled)
      missedFlowLearningSamples = 0;
    resetFlowBoundary();
  }
}

void PacketReceiver::Impl::resetFlowBoundary() {
  ++flowGeneration;
  // Keep frames already published in the kernel ring out of the next recording window.
  flowAfterSequence = capture.sequence();
}

bool PacketReceiver::Impl::getIsLearnFlow() {
  std::lock_guard<std::mutex> lock(processingMutex);
  return isLearnFlow;
}

void PacketReceiver::Impl::PacketProcessor::resetAfterCaptureGap(__u64 sequence, __u64 producerLosses) {
  receiver->tcpSessions.captureGap();
  window.clear();
  lastCaptureSequence = sequence;
  lastProducerLosses = producerLosses;
}

void PacketReceiver::Impl::PacketProcessor::processPacket(const char *data, int len, AdsCaptureInfo info,
                                                          Clock::time_point now, __u64 capturedSequence) {
  const auto packet = readCapturedIpv4(data, len, info.wire_length);
  if (!packet)
    return;
  const auto &[ip, tcp, wireLength, srcPort, destPort, proto, tcpPayloadBytes] = *packet;

  std::optional<FlowAssessment> expiredFlow;
  std::optional<TcpAssessment> tcpAssessment;
  std::optional<FlowAssessment> fullFlow;
  std::unique_lock lock(receiver->processingMutex);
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
      window.clear();
      flowGeneration = currentGeneration;
    }
    if (window.expired(now))
      expiredFlow = finishFlowWindow(true);
    window.observe({direction, ip.saddr, ip.daddr, proto}, wireLength, now);
  }

  expireConnections(now, observeFlow);
  Endpoint source(ip.saddr, srcPort), destination(ip.daddr, destPort);
  const ConnectionKey key = std::minmax(source, destination);
  if (proto == 1) {
    tcpAssessment = observeTcp(tcp, key, source, destination, direction, now, observeFlow, capturedSequence,
                               tcpPayloadBytes);
  } else if (observeFlow && proto == 2) {
    window.observeUdp(key);
  } else if (observeFlow && proto == 3) {
    window.observeIcmp();
  }
  if (observeFlow && window.count() >= receiver->flow_packs_max_count)
    fullFlow = finishFlowWindow();
  lock.unlock();

  if (expiredFlow)
    publishFlowAssessment(std::move(*expiredFlow));
  if (tcpAssessment)
    publishTcpAssessment(std::move(*tcpAssessment));
  if (fullFlow)
    publishFlowAssessment(std::move(*fullFlow));
}

SomTrainingSample makeFlowSample(const FlowObservation &flow) {
  return makeFlowSample(flowFeatures(flow), flow.anomaly);
}

std::optional<PacketReceiver::Impl::PacketProcessor::FlowAssessment>
PacketReceiver::Impl::PacketProcessor::finishFlowWindow(bool timedOut) {
  const auto model = receiver->flowState.metadata();
  auto flow = window.summarize(model.referenceWindow, receiver->flow_packs_max_count,
                               receiver->flow_min_count_packs_in_conn, timedOut);
  flow.dimension = model.dimension;
  flow.modelVersion = model.version;
  window.clear();

  if (receiver->logger) {
    std::ostringstream trace;
    trace << "size_average=" << flow.flow_size_average << " little=" << flow.flow_little_count
          << " big=" << flow.flow_big_count << " diff_ip_p=" << flow.flow_diff_ip_src_count
          << " icmp_p=" << flow.flow_icmp_count << " low=" << flow.flow_low_active_conn_count
          << " tcp_p=" << flow.flow_new_tcp_conn_count << " udp_p=" << flow.flow_udp_count;
    receiver->logger->log(trace.str());
  }

  if (receiver->isLearnFlow) {
    if (receiver->flow_learning_samples.size() < SomTrainingSample::maximumTrainingRecords) {
      auto sample = makeFlowSample(flow);
      sample.setAnomaly(receiver->flow_cur_anomaly);
      receiver->flow_learning_samples.append(std::move(sample));
    } else if (receiver->missedFlowLearningSamples < std::numeric_limits<unsigned>::max()) {
      ++receiver->missedFlowLearningSamples;
    }
    return std::nullopt;
  }

  std::optional<FlowScore> builtInScore;
  if (!receiver->scorers.flow && receiver->flowState.trained())
    builtInScore = receiver->flowState.score(makeFlowSample(flowFeatures(flow), 0.));
  return FlowAssessment{std::move(flow), builtInScore};
}

void PacketReceiver::Impl::PacketProcessor::publishFlowAssessment(FlowAssessment assessment) {
  auto &flow = assessment.observation;
  const auto input = flowFeatures(flow);
  std::lock_guard callbacks(receiver->detectorCallbacks);
  const auto score = receiver->scorers.flow ? receiver->scorers.flow(input) : assessment.builtInScore;
  if (score && score->winner >= 0) {
    flow.anomaly = score->anomaly;
    flow.winner = score->winner;
    // Installing a model clears queued SOM scores. Keep an in-flight score out of the new queue.
    std::lock_guard processing(receiver->processingMutex);
    if (flow.modelVersion == receiver->flowState.metadata().version)
      receiver->results.publishFlow(flow);
  }
  receiver->scorers.scoreAdditional(input, [receiver = receiver](DetectorScore observation) {
    receiver->results.publishAdditional(std::move(observation));
  });
}

bool PacketReceiver::Impl::takeTcpObservation(TcpObservation *result) { return results.takeTcp(result); }

bool PacketReceiver::Impl::takeFlowObservation(FlowObservation *result) { return results.takeFlow(result); }

std::optional<DetectorScore> PacketReceiver::Impl::takeDetectorScore() { return results.takeAdditional(); }

std::optional<QString> PacketReceiver::Impl::saveDetectorFeedback(DetectorId id, const QByteArray &data) {
  if (data.size() > DetectorScorers::maximumFeedbackBytes)
    return tr("Detector feedback exceeds 64 KiB.");
  const auto *detector = scorers.find(id);
  if (!detector || !detector->writeFeedback)
    return tr("This detector does not support correction.");
  std::lock_guard callbacks(detectorCallbacks);
  return detector->writeFeedback(data);
}

quint64 PacketReceiver::Impl::droppedAnomalyCount() { return results.droppedCount(); }

detection::CaptureStatistics PacketReceiver::Impl::captureStatistics() {
  detection::CaptureStatistics statistics{Clock::now()};
  capture.readStatistics(statistics);
  {
    std::lock_guard lock(processingMutex);
    statistics.tcpOpeningsWithoutTracking = tcpSessions.untrackedOpenings();
  }
  results.readStatistics(statistics);
  return statistics;
}

int PacketReceiver::Impl::getTcpAnomalyLimit() { return activeSettings().values.tcpThreshold; }
int PacketReceiver::Impl::getTcpDepth() { return activeSettings().values.tcpDepth; }
bool PacketReceiver::Impl::getTcpGenerateRules() { return activeSettings().values.tcpRules; }
int PacketReceiver::Impl::getTcpDropPorts() { return activeSettings().values.tcpDropPorts; }
int PacketReceiver::Impl::getFlowAnomalyLimit() { return activeSettings().values.flowThreshold; }
bool PacketReceiver::Impl::getFlowGenerateRules() { return activeSettings().values.flowRules; }
int PacketReceiver::Impl::getFlowMinCountPacksInConn() { return flow_min_count_packs_in_conn; }

int PacketReceiver::Impl::flowWindowPacketLimit() {
  std::lock_guard<std::mutex> lock(processingMutex);
  return flow_packs_max_count;
}

void PacketReceiver::Impl::setCurFlowAnomaly(double anomaly) {
  std::lock_guard<std::mutex> lock(processingMutex);
  if (isLearnFlow && flow_cur_anomaly != anomaly)
    resetFlowBoundary();
  flow_cur_anomaly = anomaly;
}

TrainingParameters PacketReceiver::Impl::trainingParameters() const {
  std::lock_guard<std::mutex> lock(processingMutex);
  return training;
}

QList<SomTrainingSample> PacketReceiver::Impl::getFlowLearningSamplesFromQueue() {
  std::lock_guard<std::mutex> lock(processingMutex);
  QList<SomTrainingSample> samples;
  samples.swap(flow_learning_samples);
  return samples;
}

unsigned PacketReceiver::Impl::droppedFlowLearningSamples() const {
  std::lock_guard<std::mutex> lock(processingMutex);
  return missedFlowLearningSamples;
}

void PacketReceiver::Impl::clearFlowLearningSamples() {
  std::lock_guard<std::mutex> lock(processingMutex);
  flow_learning_samples.clear();
}

void PacketReceiver::Impl::setFlowWindowPacketLimit(int max) {
  std::lock_guard update(flowModelUpdates);
  std::lock_guard<std::mutex> lock(processingMutex);
  if (max != flow_packs_max_count && max > 0 && max <= SomTrainingSample::maximumWindow) {
    flow_packs_max_count = max;
    resetFlowBoundary();
  }
}

PacketReceiver::PacketReceiver(DetectorScorers scorers) : PacketReceiver(std::move(scorers), AdsPaths{}) {}

PacketReceiver::PacketReceiver(DetectorScorers scorers, const AdsPaths &paths)
    : impl(std::make_unique<Impl>(*this, std::move(scorers), paths)) {}

PacketReceiver::~PacketReceiver() = default;
void PacketReceiver::start() { impl->start(); }
void PacketReceiver::run() { impl->run(); }
void PacketReceiver::stop() { impl->stop(); }
void PacketReceiver::setIsLearnTcp(bool enabled, int protocol) { impl->setIsLearnTcp(enabled, protocol); }
bool PacketReceiver::getIsLearnTcp() { return impl->getIsLearnTcp(); }
void PacketReceiver::setIsLearnFlow(bool enabled) { impl->setIsLearnFlow(enabled); }
bool PacketReceiver::getIsLearnFlow() { return impl->getIsLearnFlow(); }
bool PacketReceiver::takeTcpObservation(TcpObservation *result) { return impl->takeTcpObservation(result); }
bool PacketReceiver::takeFlowObservation(FlowObservation *result) {
  return impl->takeFlowObservation(result);
}
std::optional<DetectorScore> PacketReceiver::takeDetectorScore() { return impl->takeDetectorScore(); }
std::optional<QString> PacketReceiver::saveDetectorFeedback(DetectorId detector, const QByteArray &data) {
  return impl->saveDetectorFeedback(detector, data);
}
bool PacketReceiver::packCanLearned(unsigned int portDest, unsigned int portSrc) {
  return impl->packCanLearned(portDest, portSrc);
}
QList<SomTrainingSample> PacketReceiver::getFlowLearningSamplesFromQueue() {
  return impl->getFlowLearningSamplesFromQueue();
}
QList<QByteArray> PacketReceiver::getLearningStrings(int protocol, int *maxLength) {
  return impl->getLearningStrings(protocol, maxLength);
}
void PacketReceiver::clearFlowLearningSamples() { impl->clearFlowLearningSamples(); }
void PacketReceiver::clearLearningStrings() { impl->clearLearningStrings(); }
int PacketReceiver::getTcpDepth() { return impl->getTcpDepth(); }
int PacketReceiver::getTcpAnomalyLimit() { return impl->getTcpAnomalyLimit(); }
int PacketReceiver::getTcpDropPorts() { return impl->getTcpDropPorts(); }
bool PacketReceiver::getTcpGenerateRules() { return impl->getTcpGenerateRules(); }
int PacketReceiver::flowWindowPacketLimit() { return impl->flowWindowPacketLimit(); }
int PacketReceiver::getFlowMinCountPacksInConn() { return impl->getFlowMinCountPacksInConn(); }
int PacketReceiver::getFlowAnomalyLimit() { return impl->getFlowAnomalyLimit(); }
bool PacketReceiver::getFlowGenerateRules() { return impl->getFlowGenerateRules(); }
void PacketReceiver::setFlowWindowPacketLimit(int max) { impl->setFlowWindowPacketLimit(max); }
void PacketReceiver::setCurFlowAnomaly(double anomaly) { impl->setCurFlowAnomaly(anomaly); }
TrainingParameters PacketReceiver::trainingParameters() const { return impl->trainingParameters(); }
void PacketReceiver::applySettings(int depth, int window, const TrainingParameters &parameters) {
  impl->applySettings(depth, window, parameters);
}
detection::ActiveSettings PacketReceiver::activeSettings() const { return impl->activeSettings(); }
QString PacketReceiver::dataFile(const QString &name) const { return impl->dataFile(name); }
detection::SettingsUpdate
PacketReceiver::applySettings(const detection::Settings &settings,
                              const std::function<std::optional<detection::SettingsWriteError>()> &save) {
  return impl->applySettings(settings, save);
}
std::optional<QString> PacketReceiver::saveFlowSamples(const QList<SomTrainingSample> &samples, bool append,
                                                       std::optional<FlowModelVersion> correctionVersion) {
  return impl->saveFlowSamples(samples, append, correctionVersion);
}
detection::FlowModelReload PacketReceiver::reloadFlowModel() { return impl->reloadFlowModel(); }
FlowModelVersion PacketReceiver::currentFlowModelVersion() { return impl->currentFlowModelVersion(); }
int PacketReceiver::sampleReferenceWindow() const { return impl->sampleReferenceWindow(); }
QString PacketReceiver::captureError() { return impl->captureError(); }
QString PacketReceiver::flowModelError() const { return impl->flowModelError(); }
bool PacketReceiver::retrainPredictor(const QByteArray &sequence, int predictor, const QByteArray &context) {
  return impl->retrainPredictor(sequence, predictor, context);
}
QString PacketReceiver::tcpModelError() const { return impl->tcpModelError(); }
std::shared_ptr<const SelfOrganizedMap> PacketReceiver::flowModel() const { return impl->flowModel(); }
PacketReceiver::FlowModelSnapshot PacketReceiver::flowModelSnapshot() const {
  return impl->flowModelSnapshot();
}
quint64 PacketReceiver::droppedAnomalyCount() { return impl->droppedAnomalyCount(); }
quint64 PacketReceiver::droppedCaptureCount() const { return impl->droppedCaptureCount(); }
detection::CaptureStatistics PacketReceiver::captureStatistics() const { return impl->captureStatistics(); }
unsigned PacketReceiver::droppedFlowLearningSamples() const { return impl->droppedFlowLearningSamples(); }
