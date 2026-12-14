/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef ADS_PACKET_RECEIVER_IMPL_H
#define ADS_PACKET_RECEIVER_IMPL_H

#include "../Detection/domain/reaction_target.h"
#include "packet_receiver.h"
#include "packet_replay.h"
#include <QHash>

#include <QDebug>
#include <QList>
#include <QObject>
#include <QStringList>
#include <QThread>

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

#include <linux/if_packet.h>
#include <signal.h>
#include <sys/mman.h>
#include <time.h>

#include <array>
#include <atomic>
#include <condition_variable>
#include <iostream>
#include <mutex>
#include <optional>
#include <map>
#include <set>
#include <chrono>
#include <queue>
#include <sstream>
#include <vector>

#include "../Platform/logging/Logger.h"

#include "../Platform/qt/StdThread.h"

#include "../KernelAbi/ads_abi.h"
#include "capture_transport.h"

#include "../PST/pst_predictor.h"

#include "../SOM/som_training_sample.h"
#include "../SOM/selforganizedmap.h"

using namespace std;


class PacketReceiver::Impl {
public:
  Impl(PacketReceiver &owner, DetectorScorers scorers, const AdsPaths &paths, bool loadFeedback);
  ~Impl();
  using FlowModelSnapshot = PacketReceiver::FlowModelSnapshot;

  void start();
  void run();
  void stop();

  void setIsLearnTcp(bool enabled, detection::LearnProtocol protocol);
  bool getIsLearnTcp();
  void setIsLearnFlow(bool enabled);
  bool getIsLearnFlow();

  std::optional<TcpObservation> takeTcpObservation();
  std::optional<FlowObservation> takeFlowObservation();
  std::optional<DetectorScore> takeDetectorScore();
  detection::FeedbackFailure saveDetectorFeedback(DetectorId detector, const QByteArray &data);
  bool packCanLearned(std::uint16_t destinationPort, std::uint16_t sourcePort);
  QList<SomTrainingSample> getFlowLearningSamplesFromQueue();
  QList<QByteArray> getLearningStrings(detection::LearnProtocol protocol, int *maxLength);
  void clearFlowLearningSamples();
  void clearLearningStrings();
  QString tcpTrainingFile(detection::LearnProtocol protocol) const;

  int getTcpDepth();
  int getTcpAnomalyLimit();
  detection::TcpReactionPorts getTcpDropPorts();
  bool getTcpGenerateRules();

  int flowWindowPacketLimit();
  int getFlowMinCountPacksInConn();
  int getFlowAnomalyLimit();
  bool getFlowGenerateRules();
  void setFlowWindowPacketLimit(int max);
  void setCurFlowAnomaly(double anomaly);

  TrainingParameters trainingParameters() const;
  void applySettings(int depth, int window, const TrainingParameters &parameters);
  detection::ActiveSettings activeSettings() const;
  QString dataFile(const QString &name) const { return dataFiles.value(name); }
  detection::SettingsUpdate
  applySettings(const detection::Settings &settings,
                const std::function<std::optional<detection::SettingsWriteError>()> &save);
  detection::FeedbackFailure saveFlowSamples(const QList<SomTrainingSample> &samples, bool append,
                                             std::optional<FlowModelVersion> correctionVersion);
  detection::FlowModelReload reloadFlowModel();
  FlowModelVersion currentFlowModelVersion();
  int sampleReferenceWindow() const;
  QString captureError();
  QString flowModelError() const;
  detection::FeedbackFailure saveTcpFeedback(const QByteArray &sequence, detection::TcpPredictor predictor,
                                             const QByteArray &context = {});
  QString tcpModelError() const { return tcpModels.errors.join(", "); }
  std::shared_ptr<const SelfOrganizedMap> flowModel() const;
  FlowModelSnapshot flowModelSnapshot() const;
  quint64 droppedAnomalyCount();
  quint64 droppedCaptureCount() const { return capture.droppedCount(); }
  detection::CaptureStatistics captureStatistics();
  unsigned droppedFlowLearningSamples() const;

private:
  friend class PacketReceiverFixture;
  friend class capture::PacketReplay;
  PacketReceiver &owner;
  const QHash<QString, QString> dataFiles;

  using Clock = std::chrono::steady_clock;
  using Endpoint = detection::Ipv4Endpoint;
  using ConnectionKey = std::pair<Endpoint, Endpoint>;
  // Session and recording state is accessed under processingMutex.
  class TcpSessions {
  public:
    enum class Activity { Observed, Opened, UntrackedOpening };

    template <typename CaptureSequence>
    void setLearning(bool enabled, detection::LearnProtocol protocol, CaptureSequence captureSequence);
    bool learning() const { return isLearnTcp; }
    bool canLearn(std::uint16_t first, std::uint16_t second) const;
    QList<QByteArray> learningStrings(detection::LearnProtocol protocol, int *maxLength) const;
    void clearLearningStrings();
    void captureGap() { ++captureGeneration; }
    quint64 untrackedOpenings() const { return missedOpenings; }
    template <typename Closed> void expire(Clock::time_point now, Closed closed);
    template <typename Observed, typename Closed, typename SequenceReady>
    void observe(const tcphdr &tcp, const ConnectionKey &key, const Endpoint &source,
                 const Endpoint &destination, Clock::time_point now, __u64 capturedSequence,
                 unsigned payloadBytes, int depth, Observed observed, Closed closed,
                 SequenceReady sequenceReady);

  private:
    struct Connection {
      QByteArray states;
      std::uint64_t id = 0;
      QByteArray learningString;
      Clock::time_point lastSeen{};
      bool recordCurrentSession = false;
      bool established = false;
      quint64 captureGeneration = 0;
      std::array<std::optional<__u32>, 2> openings;
      std::array<std::optional<__u32>, 2> openingEnd;
      std::array<std::optional<__u32>, 2> finEnd;
      std::array<bool, 2> finAcknowledged{};
      std::array<std::optional<__u32>, 2> peerAcknowledgements;
      struct SynAck {
        __be32 sequence;
        __be32 acknowledgement;
        bool seen;
      };
      std::array<SynAck, 2> synAcks{};
    };

    void archive(Connection &connection);
    void discardRecording(Connection &connection);

    std::map<ConnectionKey, Connection> connections;
    QList<QByteArray> completedSequences;
    quint64 captureGeneration = 1;
    bool isLearnTcp = false;
    detection::LearnProtocol learnedProtocol = detection::LearnProtocol::Http;
    __u64 tcpAfterSequence = 0;
    size_t tcpLearningBytes = 0;
    quint64 missedOpenings = 0;
    std::uint64_t nextId = 0;
  };

  class PacketProcessor {
  public:
    explicit PacketProcessor(Impl &owner) : receiver(&owner) {}
    void run(CaptureTransport &transport);

  private:
    friend class PacketReceiverFixture;
    friend class capture::PacketReplay;

    class FlowWindow {
    public:
      static constexpr auto duration = std::chrono::seconds(2);
      int count() const { return flow_cur_count; }
      Clock::time_point deadline() const { return firstFlowPacket + duration; }
      bool expired(Clock::time_point now) const { return count() && now - firstFlowPacket >= duration; }
      void observe(const FlowRuleTarget &target, unsigned wireLength, Clock::time_point now);
      void observeTcp(const ConnectionKey &key, TcpSessions::Activity activity);
      void closeTcp(const ConnectionKey &key);
      void observeUdp(const ConnectionKey &key);
      void observeIcmp() { ++flow_icmp_count; }
      FlowObservation summarize(int referenceWindow, int windowLimit, int minimumActivity,
                                bool timedOut) const;
      void clear();

    private:
      int flow_cur_count = 0;
      quint64 flow_size = 0;
      int flow_little_count = 0;
      int flow_big_count = 0;
      int flow_new_tcp_conn_count = 0;
      int flow_udp_count = 0;
      int flow_icmp_count = 0;
      std::set<unsigned int> sources;
      std::map<ConnectionKey, int> tcpActivity, udpActivity;
      std::vector<int> closedTcpActivity;
      struct Attribution {
        FlowRuleTarget target;
        bool seen = false;
        bool mixed = false;
        void observe(const FlowRuleTarget &packet);
      };
      Attribution attribution{};
      Clock::time_point firstFlowPacket{};
      Clock::time_point lastFlowPacket{};
    };

    Impl *const receiver;
    FlowWindow window;
    Clock::time_point nextExpiry{};
    __u64 lastCaptureSequence = 0;
    __u64 lastProducerLosses = 0;
    quint64 flowGeneration = 0;
    capture::PacketReplay::Observer *replayObserver = nullptr;
    capture::ReplayPosition replayPosition{};
    capture::ReplayWindow replayWindow{};

    struct TcpAssessment {
      TcpObservation observation;
      QByteArray history;
      decltype(QByteArray{}.size()) preceding;
      std::optional<double> builtInScore;
      std::uint64_t session;
    };
    struct FlowAssessment {
      FlowObservation observation;
      std::optional<FlowScore> builtInScore;
      std::optional<capture::ReplayWindow> replay;
    };

    std::optional<TcpAssessment> observeTcp(const tcphdr &tcp, const ConnectionKey &key,
                                            const Endpoint &source, const Endpoint &destination,
                                            detection::ObservedDirection direction, Clock::time_point now,
                                            bool observeFlow, __u64 capturedSequence, unsigned payloadBytes);

    void processPacket(std::span<const char> bytes, AdsCaptureInfo info = {},
                       Clock::time_point now = Clock::now(), __u64 capturedSequence = 0);
    void processIdle(const std::optional<PacketRingReader::Publication> &published,
                     std::optional<Clock::time_point> replayNow = std::nullopt);
    std::optional<FlowAssessment>
    finishFlowWindow(capture::WindowClose reason = capture::WindowClose::PacketLimit);
    void publishTcpAssessment(TcpAssessment assessment);
    void publishFlowAssessment(FlowAssessment assessment);
    void expireConnections(Clock::time_point now, bool observeFlow);
    void resetAfterCaptureGap(__u64 sequence, __u64 producerLosses);
  };

  struct TcpModels {
    static constexpr double scoreFloor = .0001;
    static constexpr int order = 6;
    static constexpr std::array<const char *, 6> names{"http", "ftp", "https", "ssh", "telnet", "common"};

    static constexpr std::size_t index(detection::TcpPredictor predictor) {
      return static_cast<std::size_t>(std::to_underlying(predictor)) - 1;
    }

    std::array<PstPredictor, names.size()> predictors;
    std::array<QString, names.size()> feedbackEpochs;
    QStringList errors;
    void load(const QHash<QString, QString> &files, double feedback, bool loadFeedback);
  };

  struct PreparedFlowModel {
    std::shared_ptr<SelfOrganizedMap> map;
    QString error;
    int referenceWindow;
    int dimension;
  };

  // All access to the installed model is serialized by processingMutex.
  class FlowModelState {
  public:
    struct Metadata {
      int referenceWindow;
      int dimension;
      FlowModelVersion version;
    };

    static PreparedFlowModel prepare(const QString &path, int window, const TrainingParameters &parameters);
    bool install(PreparedFlowModel model);
    bool rebuildRequired(const TrainingParameters &active, const TrainingParameters &requested,
                         bool windowChanged) const;
    FlowModelSnapshot snapshot(detection::Settings settings) const {
      return {map, lifecycle.version(), settings};
    }
    Metadata metadata() const { return {referenceWindow, dimension, lifecycle.version()}; }
    const QString &failure() const { return error; }
    void recordFailure(QString failure) { error = std::move(failure); }
    bool trained() const { return lifecycle.hasTrainedModel(); }
    std::optional<FlowScore> score(const SomTrainingSample &sample) const;

  private:
    std::shared_ptr<const SelfOrganizedMap> map;
    QString error;
    int referenceWindow = 0;
    int dimension = 8;
    detection::FlowModelLifecycle lifecycle;
  };

  TcpModels tcpModels;
  FlowModelState flowState;
  const DetectorScorers scorers;
  // Supplied callbacks can query capture state. Acquire this without processingMutex.
  std::mutex detectorCallbacks;

  // Model and sample writers acquire this before processingMutex. Packet
  // processing only takes processingMutex and continues during preparation.
  std::mutex flowModelUpdates;
  mutable std::mutex processingMutex;
  TcpSessions tcpSessions;
  std::uint64_t processedPackets = 0;
  bool isLearnFlow = false;
  quint64 flowGeneration = 1;
  __u64 flowAfterSequence = 0;
  void resetFlowBoundary();
  int states_count = 4;
  int tcp_anomaly_limit = 40;
  detection::TcpReactionPorts tcp_drop_ports = detection::TcpReactionPorts::Any;
  bool tcp_generate_rules = false;
  TrainingParameters training;
  int flow_packs_max_count = 30;
  int flow_min_count_packs_in_conn = 2;
  int flow_anomaly_limit = 30;
  bool flow_generate_rules = false;
  double flow_cur_anomaly = 0.;
  QList<SomTrainingSample> flow_learning_samples;
  unsigned missedFlowLearningSamples = 0;

  std::unique_ptr<Logger> loggerOwner;
  Logger *logger = nullptr;
  CaptureTransport capture;

  class ResultQueues {
  public:
    template <typename Score> void publishTcp(Score score) { publish(tcp, score); }
    void publishFlow(const FlowObservation &score) {
      publish(flow, [&] { return score; });
    }
    void publishAdditional(DetectorScore score) {
      publish(additional, [&] { return std::move(score); });
    }

    std::optional<TcpObservation> takeTcp() { return take(tcp); }
    std::optional<FlowObservation> takeFlow() { return take(flow); }
    std::optional<DetectorScore> takeAdditional() { return take(additional); }
    void clearFlow() {
      std::lock_guard<std::mutex> lock(mutex);
      flow = {};
    }
    quint64 droppedCount() {
      std::lock_guard<std::mutex> lock(mutex);
      return dropped;
    }

    void readStatistics(detection::CaptureStatistics &statistics) {
      std::lock_guard lock(mutex);
      statistics.scoreQueueLosses = dropped;
      statistics.scoreQueueDepth = tcp.size() + flow.size() + additional.size();
    }

  private:
    template <typename Result, typename Score> void publish(std::queue<Result> &queue, Score score) {
      std::lock_guard<std::mutex> lock(mutex);
      if (queue.size() >= anomalyQueueLimit) {
        queue.pop();
        ++dropped;
      }
      queue.push(score());
    }
    template <typename Result> std::optional<Result> take(std::queue<Result> &queue) {
      std::lock_guard<std::mutex> lock(mutex);
      if (queue.empty())
        return std::nullopt;
      auto score = std::move(queue.front());
      queue.pop();
      return score;
    }

    std::mutex mutex;
    std::queue<TcpObservation> tcp;
    std::queue<FlowObservation> flow;
    std::queue<DetectorScore> additional;
    quint64 dropped = 0;
  };
  ResultQueues results;

  const char *protocol_from_number(int n);
  void loadSettings();
  QString settingsReadError;
  static QHash<QString, QString> resolveDataFiles(const AdsPaths &paths);
  bool installFlowModel(PreparedFlowModel model);
  detection::Settings settingsLocked() const;
  detection::SettingsUpdate
  applySettingsLocked(const detection::Settings &settings,
                      const std::function<std::optional<detection::SettingsWriteError>()> &save);
};

#endif // ADS_PACKET_RECEIVER_IMPL_H
