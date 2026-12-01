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

#include "../PST/pst_predictor.h"

#include "../SOM/samplesom.h"
#include "../SOM/selforganizedmap.h"

using namespace std;

struct NewPacketHeader {
  int flagReady;
  int size;
};

class PacksReceiver : public StdThread {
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

  void retrainPredictor(const QByteArray &sequence, int predictor);
  SelfOrganizedMap *getSOM() { return som.get(); }

private:
  friend class PacksReceiverPacketFixture;

  struct Connection {
    unsigned int ipSrc;
    unsigned int ipDest;
    unsigned int portSrc;
    unsigned int portDest;
    int packetCount;
    QByteArray states;
    QByteArray learningString;
  };

  class OutputThread : public StdThread {
  public:
    explicit OutputThread(PacksReceiver *owner) : receiver(owner) {}
    void run() override;

  private:
    friend class PacksReceiverPacketFixture;

    PacksReceiver *receiver;
    int flow_cur_count = 0;
    int flow_size = 0;
    int flow_little_count = 0;
    int flow_big_count = 0;
    int flow_new_tcp_conn_count = 0;
    int flow_udp_count = 0;
    int flow_icmp_count = 0;
    int flow_diff_ip_src_count = 0;

    void processing_packet(const char *data, int len);
    void finishFlowWindow();
    static bool isIpFromLAN(unsigned int ip);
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
  int learnedProtocol = LEARN_HTTP;
  int states_count = 4;
  int tcp_anomaly_limit = 40;
  int tcp_drop_ports = TCP_DROP_ALL_PORTS;
  bool tcp_generate_rules = true;
  unsigned int my_ip;

  int flow_packs_max_count = 30;
  int flow_min_count_packs_in_conn = 2;
  int flow_anomaly_limit = 30;
  bool flow_generate_rules = false;
  double flow_cur_anomaly = 0.;
  static constexpr int flow_som_dimension = 8;
  QList<SampleSom *> flow_learning_samples;
  std::vector<Connection> connections_tcp;
  std::vector<Connection> connections_udp;
  std::vector<Connection> connections_icmp;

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
  std::queue<std::vector<char>> outputQueue;
  size_t queuedBytes = 0;

  std::mutex anomalyMutex;
  std::queue<AnomalyNodeTCP> anomalyQueueTcp;
  std::queue<AnomalyNodeFlow> anomalyQueueFlow;

  const char *protocol_from_number(int n);
  void loadSettings();
  void initPredictors();
  void initSOM();
};

#endif // PACKSRECEIVER_H
