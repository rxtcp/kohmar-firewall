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
#include "packet_ring.h"

#include "../PST/pst_predictor.h"

#include "../SOM/samplesom.h"
#include "../SOM/selforganizedmap.h"

using namespace std;

struct TrainingParameters {
  double tcpFeedback = 2.;
  int somIterations = 150;
  int somRadius = 4;
  double somRate = .1;
};

std::unique_ptr<SampleSom> makeFlowSample(const AnomalyNodeFlow &flow);

class PacksReceiver : public StdThread {
  Q_OBJECT
public:
  explicit PacksReceiver();
  ~PacksReceiver() override;
  void run() override;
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

  TrainingParameters trainingParameters() const { return training; }
  void applySettings(int depth, int window, const TrainingParameters &parameters);
  void correctFlowSample(SampleSom &sample);
  int sampleReferenceWindow() const { return referenceWindow; }
  QString captureError();
  QString flowModelError() const { return trainingError; }
  bool retrainPredictor(const QByteArray &sequence, int predictor);
  SelfOrganizedMap *getSOM() { return som.get(); }
  static constexpr size_t anomalyQueueLimit = 1024;
  quint64 droppedAnomalyCount();

signals:
  void captureFailed(const QString &message);

private:
  friend class PacksReceiverPacketFixture;

  using Clock = std::chrono::steady_clock;
  using Endpoint = std::pair<unsigned int, unsigned int>;
  using ConnectionKey = std::pair<Endpoint, Endpoint>;
  struct Connection {
    QByteArray states;
    QByteArray learningString;
    Clock::time_point lastSeen{};
    __be32 initialSequence = 0;
    bool sawSyn = false;
    bool originIsFirst = false;
    struct SynAck {
      __be32 sequence;
      __be32 acknowledgement;
      bool seen;
    };
    std::array<SynAck, 2> synAcks{};
    unsigned finMask = 0;
  };
  struct CapturedPacket {
    std::vector<char> bytes;
    AdsCaptureInfo info;
    __u64 sequence;
  };

  class OutputThread : public StdThread {
  public:
    explicit OutputThread(PacksReceiver *owner) : receiver(owner) {}
    void run() override;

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
    std::array<Attribution, 4> attribution{};
    Clock::time_point nextExpiry{};
    quint64 flowGeneration = 0;

    void processTcp(const iphdr &ip, const tcphdr &tcp, const ConnectionKey &key,
                    unsigned direction, Clock::time_point now, bool observeFlow, std::ostringstream &trace);

    void processing_packet(const char *data, int len, AdsCaptureInfo info = {},
                           Clock::time_point now = Clock::now(), __u64 capturedSequence = 0);
    void finishFlowWindow();
    void resetFlowWindow();
  };

  class KernelDataReaderThread : public StdThread {
  public:
    explicit KernelDataReaderThread(PacksReceiver *owner) : receiver(owner) {}
    void run() override;

  private:
    PacksReceiver *receiver;
  };

  std::array<PstPredictor, 6> predictors;
  std::unique_ptr<SelfOrganizedMap> som;

  // Owns connection state and serializes training with packet processing.
  std::mutex processingMutex;
  bool isLearnTcp = false;
  bool isLearnFlow = false;
  quint64 flowGeneration = 1;
  __u64 flowAfterSequence = 0;
  void resetFlowBoundary();
  int learnedProtocol = LEARN_HTTP;
  int states_count = 4;
  int tcp_anomaly_limit = 40;
  int tcp_drop_ports = TCP_DROP_ALL_PORTS;
  bool tcp_generate_rules = true;
  TrainingParameters training;
  QString trainingError;
  int referenceWindow = 0;
  QString captureFailure;
  void reportCaptureFailure(const QString &message);
  void archive(Connection &connection);

  int flow_packs_max_count = 30;
  int flow_min_count_packs_in_conn = 2;
  int flow_anomaly_limit = 30;
  bool flow_generate_rules = false;
  double flow_cur_anomaly = 0.;
  static constexpr int flow_som_dimension = 8;
  QList<SampleSom *> flow_learning_samples;
  std::map<ConnectionKey, Connection> connections_tcp;
  QList<QByteArray> completedSequences;

  int bufferLength = 0;
  long mmapBufSize = 0;
  int delay = 0;
  std::unique_ptr<Logger> ownedLogger;
  Logger *logger = nullptr;

  std::atomic<bool> stopping{false};
  std::unique_ptr<OutputThread> outputThread;
  std::unique_ptr<KernelDataReaderThread> kernelReaderThread;
  std::mutex outputMutex;
  std::condition_variable outputReady;
  std::condition_variable stopRequested;
  std::queue<CapturedPacket> outputQueue;
  const PacketRingReader *captureRing = nullptr; // guarded by outputMutex
  size_t queuedBytes = 0;

  std::mutex anomalyMutex;
  std::queue<AnomalyNodeTCP> anomalyQueueTcp;
  std::queue<AnomalyNodeFlow> anomalyQueueFlow;
  quint64 droppedAnomalies = 0;

  const char *protocol_from_number(int n);
  void loadSettings();
  void initPredictors();
  void initSOM();
};

#endif // PACKSRECEIVER_H
