#ifndef KOHMAR_LEGACY_READER_SERVICE_H
#define KOHMAR_LEGACY_READER_SERVICE_H

#include "threading/Thread.h"

#include <atomic>
#include <cstddef>
#include <memory>
#include <pthread.h>
#include <semaphore.h>
#include <string>
#include <vector>

class Logger;
class LegacyBatchQueue;

using PacketBatch = std::vector<std::vector<char>>;

struct OutputWakeup {
  sem_t ready;
  OutputWakeup();
  ~OutputWakeup();
};

struct LegacyReaderSession;
class OutputThread : public Thread {
public:
  explicit OutputThread(LegacyReaderSession &session) : session(session) {}
  void run() override;

private:
  LegacyReaderSession &session;
};

class KernelDataReaderThread : public Thread {
public:
  explicit KernelDataReaderThread(LegacyReaderSession &session) : session(session) {}
  bool prepare();
  void run() override;
  ~KernelDataReaderThread() override;

private:
  LegacyReaderSession &session;
  char *mapping = nullptr;
  std::size_t size = 0;
  bool live = false;
};

struct LegacyReaderSession {
  explicit LegacyReaderSession(std::string configPath = {});
  ~LegacyReaderSession();

  int start();
  int stop();
  int reload();
  std::size_t queuedBatches() const;
  void logPacket(const std::string &message);
  void printPacket(const char *data, int length);

  std::string configPath;
  std::atomic<int> bufferLength{0};
  std::atomic<int> pollDelay{100};
  std::atomic<bool> logging{true};
  Logger *logger = nullptr;
  std::atomic<bool> outputStopping{false};
  std::atomic<bool> captureStopping{false};
  std::atomic<std::size_t> droppedPackets{0};
  OutputWakeup outputWakeup;
  pthread_mutex_t captureWaitMutex = PTHREAD_MUTEX_INITIALIZER;
  pthread_cond_t captureWait{};

  std::unique_ptr<LegacyBatchQueue> outputQueue;

private:
  bool captureWaitReady = false;
  std::unique_ptr<OutputThread> outputWorker;
  std::unique_ptr<KernelDataReaderThread> captureWorker;
};

const char *protocol_from_number(int number);

#endif
