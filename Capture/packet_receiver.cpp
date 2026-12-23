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
#include <expected>

namespace {
using detection::IpProtocol;
using detection::ObservedDirection;

ObservedDirection observedDirection(std::uint32_t mask) {
  switch (mask) {
  case 1:
    return ObservedDirection::Input;
  case 2:
    return ObservedDirection::Output;
  default:
    return ObservedDirection::Unknown;
  }
}

constexpr int maxPacketSize = ADS_CAPTURE_BYTES;
struct CapturedIpv4Packet {
  iphdr ip{};
  tcphdr tcp{};
  unsigned wireLength = 0;
  std::uint16_t sourcePort = 0;
  std::uint16_t destinationPort = 0;
  IpProtocol protocol = IpProtocol::Other;
  unsigned tcpPayloadBytes = 0;
};

std::expected<CapturedIpv4Packet, capture::PacketSkip> readCapturedIpv4(std::span<const char> bytes,
                                                                        unsigned reportedLength) {
  CapturedIpv4Packet packet;
  auto &ip = packet.ip;
  auto &tcp = packet.tcp;
  if (bytes.size() < sizeof(ip))
    return std::unexpected(capture::PacketSkip::Truncated);
  std::memcpy(&ip, bytes.data(), sizeof(ip));
  const unsigned ipLength = ip.ihl * 4u;
  auto &wireLength = packet.wireLength;
  wireLength = ntohs(ip.tot_len);
  if (wireLength == 0 && ip.protocol == IPPROTO_TCP && reportedLength > 65535)
    wireLength = reportedLength;
  if (ip.version != 4 || ipLength < sizeof(ip) || wireLength < ipLength)
    return std::unexpected(capture::PacketSkip::Malformed);
  if (ipLength > bytes.size() ||
      (wireLength > bytes.size() && (bytes.size() != maxPacketSize || reportedLength != wireLength)))
    return std::unexpected(capture::PacketSkip::Truncated);

  const auto transport = bytes.subspan(ipLength, std::min<std::size_t>(wireLength, bytes.size()) - ipLength);
  if (ntohs(ip.frag_off) & 0x3fff)
    return std::unexpected(
        capture::PacketSkip::Fragment); // Capture points normally see reassembled datagrams.
  if (ip.protocol == IPPROTO_TCP) {
    if (transport.size() < sizeof(tcp))
      return std::unexpected(capture::PacketSkip::Malformed);
    std::memcpy(&tcp, transport.data(), sizeof(tcp));
    const unsigned tcpLength = tcp.doff * 4u;
    if (tcpLength < sizeof(tcp) || tcpLength > transport.size())
      return std::unexpected(capture::PacketSkip::Malformed);
    packet.sourcePort = ntohs(tcp.source);
    packet.destinationPort = ntohs(tcp.dest);
    packet.protocol = IpProtocol::Tcp;
    packet.tcpPayloadBytes = wireLength - ipLength - tcpLength;
  } else if (ip.protocol == IPPROTO_UDP) {
    udphdr udp{};
    if (transport.size() < sizeof(udp))
      return std::unexpected(capture::PacketSkip::Malformed);
    std::memcpy(&udp, transport.data(), sizeof(udp));
    const auto udpLength = ntohs(udp.len);
    if (udpLength < sizeof(udp) || unsigned(udpLength) > wireLength - ipLength)
      return std::unexpected(capture::PacketSkip::Malformed);
    packet.sourcePort = ntohs(udp.source);
    packet.destinationPort = ntohs(udp.dest);
    packet.protocol = IpProtocol::Udp;
  } else if (ip.protocol == IPPROTO_ICMP) {
    if (transport.size() < 8)
      return std::unexpected(capture::PacketSkip::Malformed);
    packet.protocol = IpProtocol::Icmp;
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
          flow.dimension == 9 ? FlowFeatures::Layout::WithPacketRate : FlowFeatures::Layout::Legacy};
}

SomTrainingSample makeFlowSample(const FlowFeatures &features, double label) {
  const auto coefficients = features.coefficients();
  SomTrainingSample sample(static_cast<int>(coefficients.size()));
  sample.setAnomaly(label);
  sample.setCoefficients(coefficients);
  return sample;
}
} // namespace

FlowFeatures capture::trainingFeatures(const FlowObservation &flow) {
  return flowFeatures(flow);
}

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

PacketReceiver::Impl::Impl(PacketReceiver &owner, DetectorScorers detectors, const AdsPaths &paths,
                           bool loadFeedback)
    : owner(owner), dataFiles(resolveDataFiles(paths)), scorers(std::move(detectors)) {
  QObject::connect(&capture, &CaptureTransport::failed, &owner, &PacketReceiver::captureFailed,
                   Qt::DirectConnection);
  QObject::connect(&capture, &CaptureTransport::recovered, &owner, &PacketReceiver::captureRecovered,
                   Qt::DirectConnection);
  loadSettings();
  tcpModels.load(dataFiles, training.tcpFeedback, loadFeedback);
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

void PacketReceiver::Impl::PacketProcessor::processPacket(std::span<const char> bytes, AdsCaptureInfo info,
                                                          Clock::time_point now, __u64 capturedSequence) {
  const auto packet = readCapturedIpv4(bytes, info.wire_length);
  if (!packet) {
    if (replayObserver) {
      processIdle(std::nullopt, now);
      replayObserver->skipped(replayPosition, packet.error());
    }
    return;
  }
  const auto &[ip, tcp, wireLength, srcPort, destPort, proto, tcpPayloadBytes] = *packet;
  if (replayObserver)
    replayObserver->packet(
        {replayPosition, {ip.saddr, srcPort}, {ip.daddr, destPort}, ip.protocol, wireLength});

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
  const auto direction = observedDirection(info.direction);
  if (observeFlow) {
    if (flowGeneration != currentGeneration) {
      window.clear();
      flowGeneration = currentGeneration;
    }
    if (window.expired(now))
      expiredFlow = finishFlowWindow(capture::WindowClose::Timeout);
    if (replayObserver) {
      if (!window.count())
        replayWindow.first = replayPosition;
      replayWindow.last = replayPosition;
      replayWindow.packetIndices.push_back(replayPosition.index);
    }
    window.observe({direction, ip.saddr, ip.daddr, proto}, wireLength, now);
  }

  expireConnections(now, observeFlow);
  const Endpoint source{ip.saddr, srcPort}, destination{ip.daddr, destPort};
  const ConnectionKey key = std::minmax(source, destination);
  if (proto == IpProtocol::Tcp) {
    tcpAssessment = observeTcp(tcp, key, source, destination, direction, now, observeFlow, capturedSequence,
                               tcpPayloadBytes);
  } else if (observeFlow && proto == IpProtocol::Udp) {
    window.observeUdp(key);
  } else if (observeFlow && proto == IpProtocol::Icmp) {
    window.observeIcmp();
  }
  if (observeFlow && window.count() >= receiver->flow_packs_max_count)
    fullFlow = finishFlowWindow();
  ++receiver->processedPackets;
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
PacketReceiver::Impl::PacketProcessor::finishFlowWindow(capture::WindowClose reason) {
  const auto model = receiver->flowState.metadata();
  auto flow =
      window.summarize(model.referenceWindow, receiver->flow_packs_max_count,
                       receiver->flow_min_count_packs_in_conn, reason != capture::WindowClose::PacketLimit);
  flow.dimension = model.dimension;
  flow.modelVersion = model.version;
  std::optional<capture::ReplayWindow> recorded;
  if (replayObserver) {
    replayWindow.reason = reason;
    replayWindow.closedAt = reason == capture::WindowClose::Timeout ? window.deadline().time_since_epoch()
                                                                    : replayPosition.elapsed;
    recorded.emplace(std::move(replayWindow));
    replayWindow = {};
  }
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
  return FlowAssessment{std::move(flow), builtInScore, std::move(recorded)};
}

void PacketReceiver::Impl::PacketProcessor::publishFlowAssessment(FlowAssessment assessment) {
  auto &flow = assessment.observation;
  const auto input = flowFeatures(flow);
  std::unique_lock callbacks(receiver->detectorCallbacks);
  const auto score = receiver->scorers.flow ? receiver->scorers.flow(input) : assessment.builtInScore;
  if (score && score->winner >= 0) {
    flow.anomaly = score->anomaly;
    flow.winner = score->winner;
    if (replayObserver) {
      callbacks.unlock();
      replayObserver->flow(*assessment.replay, flow);
      return;
    }
    // Installing a model clears queued SOM scores. Keep an in-flight score out of the new queue.
    std::lock_guard processing(receiver->processingMutex);
    if (flow.modelVersion == receiver->flowState.metadata().version)
      receiver->results.publishFlow(flow);
  }
  receiver->scorers.scoreAdditional(input, [receiver = receiver](DetectorScore observation) {
    receiver->results.publishAdditional(std::move(observation));
  });
}

std::optional<TcpObservation> PacketReceiver::Impl::takeTcpObservation() { return results.takeTcp(); }

std::optional<FlowObservation> PacketReceiver::Impl::takeFlowObservation() { return results.takeFlow(); }

std::optional<DetectorScore> PacketReceiver::Impl::takeDetectorScore() { return results.takeAdditional(); }

detection::FeedbackFailure PacketReceiver::Impl::saveDetectorFeedback(DetectorId id, const QByteArray &data) {
  using Error = detection::FeedbackError;
  if (data.size() > DetectorScorers::maximumFeedbackBytes)
    return Error{Error::Reason::InvalidRecord};
  const auto *detector = scorers.find(id);
  if (!detector || !detector->writeFeedback)
    return Error{Error::Reason::Unsupported};
  std::lock_guard callbacks(detectorCallbacks);
  if (auto failure = detector->writeFeedback(data))
    return Error{Error::Reason::WriteFailed, std::move(*failure)};
  return std::nullopt;
}

quint64 PacketReceiver::Impl::droppedAnomalyCount() { return results.droppedCount(); }

detection::CaptureStatistics PacketReceiver::Impl::captureStatistics() {
  detection::CaptureStatistics statistics{Clock::now()};
  capture.readStatistics(statistics);
  {
    std::lock_guard lock(processingMutex);
    statistics.tcpOpeningsWithoutTracking = tcpSessions.untrackedOpenings();
    statistics.processedPackets = processedPackets;
  }
  results.readStatistics(statistics);
  return statistics;
}

int PacketReceiver::Impl::getTcpAnomalyLimit() { return activeSettings().values.tcpThreshold; }
int PacketReceiver::Impl::getTcpDepth() { return activeSettings().values.tcpDepth; }
bool PacketReceiver::Impl::getTcpGenerateRules() { return activeSettings().values.tcpRules; }
detection::TcpReactionPorts PacketReceiver::Impl::getTcpDropPorts() {
  return activeSettings().values.tcpDropPorts;
}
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
    : PacketReceiver(std::move(scorers), paths, true) {}

PacketReceiver::PacketReceiver(DetectorScorers scorers, const AdsPaths &paths, bool loadFeedback)
    : impl(std::make_unique<Impl>(*this, std::move(scorers), paths, loadFeedback)) {}

PacketReceiver::~PacketReceiver() = default;
void PacketReceiver::start() { impl->start(); }
void PacketReceiver::run() { impl->run(); }
void PacketReceiver::stop() { impl->stop(); }
void PacketReceiver::setIsLearnTcp(bool enabled, detection::LearnProtocol protocol) {
  impl->setIsLearnTcp(enabled, protocol);
}
bool PacketReceiver::getIsLearnTcp() { return impl->getIsLearnTcp(); }
void PacketReceiver::setIsLearnFlow(bool enabled) { impl->setIsLearnFlow(enabled); }
bool PacketReceiver::getIsLearnFlow() { return impl->getIsLearnFlow(); }
std::optional<TcpObservation> PacketReceiver::takeTcpObservation() { return impl->takeTcpObservation(); }
std::optional<FlowObservation> PacketReceiver::takeFlowObservation() { return impl->takeFlowObservation(); }
std::optional<DetectorScore> PacketReceiver::takeDetectorScore() { return impl->takeDetectorScore(); }
detection::FeedbackFailure PacketReceiver::saveDetectorFeedback(DetectorId detector, const QByteArray &data) {
  return impl->saveDetectorFeedback(detector, data);
}
bool PacketReceiver::packCanLearned(std::uint16_t destinationPort, std::uint16_t sourcePort) {
  return impl->packCanLearned(destinationPort, sourcePort);
}
QList<SomTrainingSample> PacketReceiver::getFlowLearningSamplesFromQueue() {
  return impl->getFlowLearningSamplesFromQueue();
}
QList<QByteArray> PacketReceiver::getLearningStrings(detection::LearnProtocol protocol, int *maxLength) {
  return impl->getLearningStrings(protocol, maxLength);
}
void PacketReceiver::clearFlowLearningSamples() { impl->clearFlowLearningSamples(); }
QString PacketReceiver::tcpTrainingFile(detection::LearnProtocol protocol) const {
  return impl->tcpTrainingFile(protocol);
}
void PacketReceiver::clearLearningStrings() { impl->clearLearningStrings(); }
int PacketReceiver::getTcpDepth() { return impl->getTcpDepth(); }
int PacketReceiver::getTcpAnomalyLimit() { return impl->getTcpAnomalyLimit(); }
detection::TcpReactionPorts PacketReceiver::getTcpDropPorts() { return impl->getTcpDropPorts(); }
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
detection::FeedbackFailure
PacketReceiver::saveFlowSamples(const QList<SomTrainingSample> &samples, bool append,
                                std::optional<FlowModelVersion> correctionVersion) {
  return impl->saveFlowSamples(samples, append, correctionVersion);
}
detection::FlowModelReload PacketReceiver::reloadFlowModel() { return impl->reloadFlowModel(); }
FlowModelVersion PacketReceiver::currentFlowModelVersion() { return impl->currentFlowModelVersion(); }
int PacketReceiver::sampleReferenceWindow() const { return impl->sampleReferenceWindow(); }
QString PacketReceiver::captureError() { return impl->captureError(); }
QString PacketReceiver::flowModelError() const { return impl->flowModelError(); }
detection::FeedbackFailure PacketReceiver::saveTcpFeedback(const QByteArray &sequence,
                                                           detection::TcpPredictor predictor,
                                                           const QByteArray &context) {
  return impl->saveTcpFeedback(sequence, predictor, context);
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
