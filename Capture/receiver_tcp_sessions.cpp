#include "packet_receiver_impl.h"

#include <algorithm>
#include <chrono>

namespace {
constexpr size_t maximumTcpSessions = 100000;
constexpr size_t maximumTcpRecordingBytes = 16 * 1024 * 1024;
constexpr size_t tcpRecordOverhead = sizeof(QByteArray) + 2 * sizeof(void *);

detection::TcpPredictor predictorFor(std::uint16_t first, std::uint16_t second) {
  using detection::TcpPredictor;
  if (first == 80 || second == 80 || first == 8080 || second == 8080)
    return TcpPredictor::Http;
  if (first == 20 || second == 20 || first == 21 || second == 21)
    return TcpPredictor::Ftp;
  if (first == 443 || second == 443)
    return TcpPredictor::Https;
  if (first == 22 || second == 22)
    return TcpPredictor::Ssh;
  if (first == 23 || second == 23)
    return TcpPredictor::Telnet;
  return TcpPredictor::Common;
}

} // namespace

bool PacketReceiver::Impl::TcpSessions::canLearn(std::uint16_t first, std::uint16_t second) const {
  return learnedProtocol == detection::LearnProtocol::All ||
         detection::predictorForTraining(learnedProtocol) == predictorFor(first, second);
}

template <typename CaptureSequence>
void PacketReceiver::Impl::TcpSessions::setLearning(bool enabled, detection::LearnProtocol protocol,
                                                    CaptureSequence captureSequence) {
  if (enabled && !isLearnTcp) {
    completedSequences.clear();
    tcpLearningBytes = 0;
    for (auto &entry : connections) {
      entry.second.learningString.clear();
      entry.second.recordCurrentSession = false;
    }
    tcpAfterSequence = captureSequence();
  }
  isLearnTcp = enabled;
  learnedProtocol = protocol;
}

QList<QByteArray> PacketReceiver::Impl::TcpSessions::learningStrings(detection::LearnProtocol protocol,
                                                                     int *maxLength) const {
  QList<QByteArray> sequences;
  *maxLength = 0;
  if (!isLearnTcp && protocol == learnedProtocol) {
    sequences = completedSequences;
    for (const auto &entry : connections) {
      if (entry.second.captureGeneration == captureGeneration && !entry.second.learningString.isEmpty())
        sequences.append(entry.second.learningString);
    }
    for (const auto &sequence : sequences)
      *maxLength = std::max(*maxLength, static_cast<int>(sequence.size()));
  }
  return sequences;
}

void PacketReceiver::Impl::TcpSessions::clearLearningStrings() {
  if (!isLearnTcp) {
    completedSequences.clear();
    tcpLearningBytes = 0;
    for (auto &entry : connections)
      entry.second.learningString.clear();
  }
}

void PacketReceiver::Impl::TcpSessions::archive(Connection &connection) {
  if (connection.captureGeneration != captureGeneration) {
    discardRecording(connection);
  } else if (!connection.learningString.isEmpty()) {
    completedSequences.append(std::move(connection.learningString));
  }
}

void PacketReceiver::Impl::TcpSessions::discardRecording(Connection &connection) {
  if (!connection.learningString.isEmpty()) {
    tcpLearningBytes -= tcpRecordOverhead + static_cast<std::size_t>(connection.learningString.size());
    connection.learningString.clear();
  }
  connection.recordCurrentSession = false;
}

template <typename Closed>
void PacketReceiver::Impl::TcpSessions::expire(Clock::time_point now, Closed closed) {
  for (auto it = connections.begin(); it != connections.end();) {
    if (now - it->second.lastSeen >= std::chrono::minutes(5)) {
      closed(it->first);
      archive(it->second);
      it = connections.erase(it);
    } else {
      ++it;
    }
  }
}

template <typename Observed, typename Closed, typename SequenceReady>
void PacketReceiver::Impl::TcpSessions::observe(const tcphdr &tcp, const ConnectionKey &key,
                                                const Endpoint &source, const Endpoint &destination,
                                                Clock::time_point now, __u64 capturedSequence,
                                                unsigned payloadBytes, int depth, Observed observed,
                                                Closed closed, SequenceReady sequenceReady) {
  auto it = connections.find(key);
  const bool first = key.first == source;
  const unsigned side = first ? 0 : 1;
  const unsigned opposite = 1 - side;
  const bool opening = tcp.syn && !tcp.ack;
  const auto sequence = ntohl(tcp.seq);
  const auto synEnd = sequence + payloadBytes + 1;
  const auto acknowledgement = ntohl(tcp.ack_seq);
  const bool recording = isLearnTcp && canLearn(source.port, destination.port);
  if (it != connections.end()) {
    const auto &old = it->second;
    const auto &previousSyn = old.openings[side];
    const auto &reply = old.synAcks[opposite];
    const bool followsReply = reply.seen && ntohl(reply.acknowledgement) == synEnd;
    const bool newSession = opening && (previousSyn ? *previousSyn != sequence
                                                    : (!old.openings[opposite] && !followsReply) ||
                                                          old.established || old.finEnd[0] || old.finEnd[1]);
    if (now - old.lastSeen >= std::chrono::minutes(5) || newSession) {
      closed(key);
      archive(it->second);
      connections.erase(it);
      it = connections.end();
    }
  }
  bool opened = false;
  if (it == connections.end()) {
    if (connections.size() >= maximumTcpSessions) {
      if (opening)
        ++missedOpenings;
      observed(opening ? Activity::UntrackedOpening : Activity::Observed);
      return;
    }
    it = connections.emplace(key, Connection{}).first;
    it->second.captureGeneration = captureGeneration;
    it->second.id = ++nextId;
    it->second.recordCurrentSession =
        recording && tcp.syn && !tcp.rst && (!capturedSequence || capturedSequence > tcpAfterSequence);
    opened = opening;
  }
  observed(opened ? Activity::Opened : Activity::Observed);
  auto &connection = it->second;
  if (connection.captureGeneration != captureGeneration) {
    discardRecording(connection);
    connection.states.clear();
    connection.captureGeneration = captureGeneration;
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
  const char state = '0' + tcp.syn + 2 * tcp.ack + 4 * tcp.psh + 8 * tcp.rst + 16 * tcp.urg + 32 * tcp.fin;
  connection.states.append(state);
  const auto window = std::min(decltype(connection.states.size())(depth), connection.states.size());
  const auto retained = window + TcpModels::order;
  if (connection.states.size() > retained)
    connection.states.remove(0, connection.states.size() - retained);
  const auto preceding = connection.states.size() - window;
  sequenceReady(connection.states, preceding, recording, connection.id);
  if (recording) {
    const auto additionalBytes = 1 + (connection.learningString.isEmpty() ? tcpRecordOverhead : 0);
    if (connection.recordCurrentSession) {
      if (connection.learningString.size() >= maximumRecordedTcpStates ||
          tcpLearningBytes > maximumTcpRecordingBytes - additionalBytes) {
        discardRecording(connection);
      } else {
        connection.learningString.append(state);
        tcpLearningBytes += additionalBytes;
      }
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
    closed(key);
    archive(connection);
    connections.erase(it);
  }
}

void PacketReceiver::Impl::setIsLearnTcp(bool enabled, detection::LearnProtocol protocol) {
  std::lock_guard<std::mutex> lock(processingMutex);
  tcpSessions.setLearning(enabled, protocol, [this] { return capture.sequence(); });
}

bool PacketReceiver::Impl::getIsLearnTcp() {
  std::lock_guard<std::mutex> lock(processingMutex);
  return tcpSessions.learning();
}

bool PacketReceiver::Impl::packCanLearned(std::uint16_t destinationPort, std::uint16_t sourcePort) {
  std::lock_guard<std::mutex> lock(processingMutex);
  return tcpSessions.canLearn(destinationPort, sourcePort);
}

QList<QByteArray> PacketReceiver::Impl::getLearningStrings(detection::LearnProtocol protocol,
                                                           int *maxLength) {
  std::lock_guard<std::mutex> lock(processingMutex);
  return tcpSessions.learningStrings(protocol, maxLength);
}

void PacketReceiver::Impl::clearLearningStrings() {
  std::lock_guard<std::mutex> lock(processingMutex);
  tcpSessions.clearLearningStrings();
}

void PacketReceiver::Impl::PacketProcessor::expireConnections(Clock::time_point now, bool observeFlow) {
  if (now < nextExpiry)
    return;
  receiver->tcpSessions.expire(now, [&](const ConnectionKey &key) {
    if (observeFlow)
      window.closeTcp(key);
  });
  nextExpiry = now + std::chrono::minutes(1);
}

std::optional<PacketReceiver::Impl::PacketProcessor::TcpAssessment>
PacketReceiver::Impl::PacketProcessor::observeTcp(const tcphdr &tcp, const ConnectionKey &key,
                                                  const Endpoint &source, const Endpoint &destination,
                                                  detection::ObservedDirection direction,
                                                  Clock::time_point now, bool observeFlow,
                                                  __u64 capturedSequence, unsigned payloadBytes) {
  std::optional<TcpAssessment> assessment;
  const auto observed = [&](TcpSessions::Activity activity) {
    if (observeFlow)
      window.observeTcp(key, activity);
  };
  const auto closed = [&](const ConnectionKey &finished) {
    if (observeFlow)
      window.closeTcp(finished);
  };
  const auto assessSequence = [&](const QByteArray &sequence, decltype(sequence.size()) preceding,
                                  bool recording, std::uint64_t session) {
    if (recording) {
      if (receiver->logger)
        receiver->logger->log(std::string("states: ") + (sequence.constData() + preceding));
      return;
    }
    const auto predictor = predictorFor(source.port, destination.port);
    const auto history = std::string_view(sequence.constData(), static_cast<std::size_t>(sequence.size()));
    const auto builtIn = receiver->scorers.tcp
                             ? std::nullopt
                             : receiver->tcpModels.predictors[TcpModels::index(predictor)].scoreWindow(
                                   history, static_cast<std::size_t>(preceding), TcpModels::scoreFloor);
    assessment = TcpAssessment{
        {source, destination, 0., predictor, {}, direction, {}}, sequence, preceding, builtIn, session};
  };
  receiver->tcpSessions.observe(tcp, key, source, destination, now, capturedSequence, payloadBytes,
                                receiver->states_count, observed, closed, assessSequence);
  return assessment;
}

void PacketReceiver::Impl::PacketProcessor::publishTcpAssessment(TcpAssessment assessment) {
  auto &observation = assessment.observation;
  const auto &history = assessment.history;
  const TcpSequence input{std::string_view(history.constData(), static_cast<std::size_t>(history.size())),
                          static_cast<std::size_t>(assessment.preceding), observation.predictor};
  std::unique_lock callbacks(receiver->detectorCallbacks);
  const auto score = receiver->scorers.tcp ? receiver->scorers.tcp(input) : assessment.builtInScore;
  if (receiver->logger) {
    std::ostringstream trace;
    trace << "states: " << history.constData() + assessment.preceding;
    if (score)
      trace << " " << TcpModels::names[TcpModels::index(observation.predictor)] << " score=" << *score;
    receiver->logger->log(trace.str());
  }
  if (score) {
    observation.anomaly = *score;
    // The packet processor will extend the session history on the next packet.
    observation.states =
        QByteArray(history.constData() + assessment.preceding, history.size() - assessment.preceding);
    observation.context = history.left(assessment.preceding);
    if (replayObserver) {
      callbacks.unlock();
      replayObserver->tcp(replayPosition, assessment.session, observation);
      return;
    }
    receiver->results.publishTcp([&] { return std::move(observation); });
  }
  receiver->scorers.scoreAdditional(input, [receiver = receiver](DetectorScore result) {
    receiver->results.publishAdditional(std::move(result));
  });
}
