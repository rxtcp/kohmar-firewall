/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef PACKSRECEIVER_H
#define PACKSRECEIVER_H

#include <QDebug>
#include <QList>
#include <QObject>
#include <QStringList>
#include <QThread>

#include "../config.h"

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

// my custom classes
#include "../Common/utils/DaemonService.h"
#include "../Common/utils/Service.h"

#include "../Common/utils/Logger.h"
#include "../Common/utils/NullLogger.h"
#include "../Common/utils/PrintfLogger.h"
#include "../Common/utils/SyslogLogger.h"

#include "../Common/utils/LowLevelSocket.h"
#include "../Common/utils/StdThread.h"
#include "../Common/utils/Thread.h"

#include "../Common/utils/UnixLowLevelSocket.h"

#include "../Common/utils/ConfigReader.h"
#include "../Common/utils/PlatformFactory.h"
#include "../Common/utils/UnixSemaphore.h"

//#include "../Common/ConnectionTree.h"
#include "../Common/structs.h"
#include "detection_input.h"
#include "packet_ring.h"

#include "../PST/pst_predictor.h"

#include "../SOM/samplesom.h"
#include "../SOM/selforganizedmap.h"

using namespace std;

struct TrainingParameters : SomTrainingParameters {
  double tcpFeedback = 2.;
};

std::unique_ptr<SampleSom> makeFlowSample(const AnomalyNodeFlow &flow);

class PacksReceiver : public StdThread {
  Q_OBJECT
public:
  explicit PacksReceiver(DetectorScorers scorers = {});
  ~PacksReceiver() override;
  void start();
  void run();
  void stop();

  void setIsLearnTcp(bool enabled, int protocol);
  bool getIsLearnTcp();
  void setIsLearnFlow(bool enabled);
  bool getIsLearnFlow();

  bool getTcpAnomalyFromQueue(AnomalyNodeTCP *result);
  bool getFlowAnomalyFromQueue(AnomalyNodeFlow *result);
  bool packCanLearned(unsigned int portDest, unsigned int portSrc);
  QList<SampleSom *> getFlowLearningSamplesFromQueue();
  QList<QByteArray> getLearningStrings(int protocol, int *maxLength);
  void clearFlowLearningSamples();
  void clearLearningStrings();

  int getTcpDepth();
  int getTcpAnomalyLimit();
  int getTcpDropPorts();
  bool getTcpGenerateRules();

  int getFlowPacksMaxCount();
  int getFlowMinCountPacksInConn();
  int getFlowAnomalyLimit();
  bool getFlowGenerateRules();
  void setFlowPacksMaxCount(int max);
  void setCurFlowAnomaly(double anomaly);

  TrainingParameters trainingParameters() const;
  void applySettings(int depth, int window, const TrainingParameters &parameters);
  void reloadFlowModel();
  quint64 currentFlowModelVersion();
  int sampleReferenceWindow() const;
  QString captureError();
  QString flowModelError() const;
  bool retrainPredictor(const QByteArray &sequence, int predictor, const QByteArray &context = {});
  QString tcpModelError() const { return tcpModels.errors.join(", "); }
  SelfOrganizedMap *getSOM() { return flowState.map.get(); }
  std::shared_ptr<const SelfOrganizedMap> flowModel() const;
  static constexpr size_t anomalyQueueLimit = 1024;
  static constexpr int maximumRecordedTcpStates = 65536;
  static constexpr int minimumFlowWindow = 20;
  static constexpr int minimumTcpThreshold = 6;
  quint64 droppedAnomalyCount();
  quint64 droppedCaptureCount() const { return droppedCapture.load(); }
  unsigned droppedFlowLearningSamples() const;

signals:
  void captureFailed(const QString &message);
  void captureRecovered();

private:
  friend class PacksReceiverPacketFixture;

  using Clock = std::chrono::steady_clock;
  using Endpoint = std::pair<unsigned int, unsigned int>;
  using ConnectionKey = std::pair<Endpoint, Endpoint>;
  struct Connection {
    QByteArray states;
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
  struct CapturedPacket {
    std::array<char, ADS_CAPTURE_BYTES> bytes;
    int length = 0;
    AdsCaptureInfo info{};
    __u64 sequence = 0;
  };

  class OutputThread : public StdThread {
  public:
    explicit OutputThread(PacksReceiver *owner) : receiver(owner) {}
    void run();

  private:
    friend class PacksReceiverPacketFixture;

    PacksReceiver *receiver;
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
    void finishTcpSession(const ConnectionKey &key);
    struct Attribution {
      FlowRuleTarget target;
      bool seen = false;
      bool mixed = false;
      void observe(const FlowRuleTarget &packet);
    };
    Attribution attribution{};
    Clock::time_point firstFlowPacket{};
    Clock::time_point lastFlowPacket{};
    Clock::time_point nextExpiry{};
    __u64 lastCaptureSequence = 0;
    __u64 lastProducerLosses = 0;
    quint64 flowGeneration = 0;

    void processTcp(const iphdr &ip, const tcphdr &tcp, const ConnectionKey &key,
                    unsigned direction, Clock::time_point now, bool observeFlow,
                    __u64 capturedSequence, unsigned payloadBytes, std::ostringstream &trace);

    void processing_packet(const char *data, int len, AdsCaptureInfo info = {},
                           Clock::time_point now = Clock::now(), __u64 capturedSequence = 0);
    void finishFlowWindow(bool timedOut = false);
    void resetFlowWindow();
    void expireConnections(Clock::time_point now, bool observeFlow);
    void resetAfterCaptureGap(__u64 sequence, __u64 producerLosses);
  };

  class KernelDataReaderThread : public StdThread {
  public:
    explicit KernelDataReaderThread(PacksReceiver *owner) : receiver(owner) {}
    void run();

  private:
    PacksReceiver *receiver;
  };

  struct TcpModels {
    std::array<PstPredictor, 6> predictors;
    std::array<QString, 6> feedbackEpochs;
    QStringList errors;
    void load(double feedback);
  };

  struct PreparedFlowModel {
    std::unique_ptr<SelfOrganizedMap> map;
    QString error;
    int referenceWindow;
    int dimension;
  };

  struct FlowModelState {
    std::shared_ptr<SelfOrganizedMap> map;
    QString error;
    bool trained = false;
    int referenceWindow = 0;
    int dimension = 8;
    quint64 version = 0;

    static PreparedFlowModel prepare(int window, const TrainingParameters &parameters);
    bool install(PreparedFlowModel model);
  };

  TcpModels tcpModels;
  FlowModelState flowState;
  DetectorScorers scorers;

  // Owns connection state and serializes training with packet processing.
  mutable std::mutex processingMutex;
  quint64 captureGeneration = 1;
  bool isLearnTcp = false;
  __u64 tcpAfterSequence = 0;
  size_t tcpLearningBytes = 0;
  bool isLearnFlow = false;
  quint64 flowGeneration = 1;
  __u64 flowAfterSequence = 0;
  void resetFlowBoundary();
  int learnedProtocol = LEARN_HTTP;
  int states_count = 4;
  int tcp_anomaly_limit = 40;
  int tcp_drop_ports = TCP_DROP_ALL_PORTS;
  bool tcp_generate_rules = false;
  TrainingParameters training;
  QString captureFailure;
  void reportCaptureFailure(const QString &message);
  void requestCaptureStop();
  void clearCaptureFailure();
  void archive(Connection &connection);
  void discardRecording(Connection &connection);
  __u64 captureSequence() const;

  int flow_packs_max_count = 30;
  int flow_min_count_packs_in_conn = 2;
  int flow_anomaly_limit = 30;
  bool flow_generate_rules = false;
  double flow_cur_anomaly = 0.;
  QList<SampleSom *> flow_learning_samples;
  unsigned missedFlowLearningSamples = 0;
  std::map<ConnectionKey, Connection> connections_tcp;
  QList<QByteArray> completedSequences;

  int bufferLength = 0;
  int delay = 0;
  std::unique_ptr<Logger> ownedLogger;
  Logger *logger = nullptr;

  std::atomic<bool> stopping{false};
  std::unique_ptr<OutputThread> outputThread;
  std::unique_ptr<KernelDataReaderThread> kernelReaderThread;
  std::mutex outputMutex;
  std::condition_variable outputReady;
  std::condition_variable stopRequested;
  std::vector<CapturedPacket> outputQueue;
  const PacketRingReader *captureRing = nullptr; // guarded by outputMutex
  __u64 captureReadThrough = 0;
  bool pollCapture = false;
  size_t outputHead = 0;
  size_t queuedPackets = 0;
  std::atomic<quint64> droppedCapture{0};

  std::mutex anomalyMutex;
  std::queue<AnomalyNodeTCP> anomalyQueueTcp;
  std::queue<AnomalyNodeFlow> anomalyQueueFlow;
  quint64 droppedAnomalies = 0;

  const char *protocol_from_number(int n);
  void loadSettings();
  bool installFlowModel(PreparedFlowModel model);
};

#endif // PACKSRECEIVER_H
