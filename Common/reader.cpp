#include "legacy_reader_service.h"
#include <algorithm>
#include <memory>
#include <mutex>
#include <optional>
#include <semaphore.h>
#include <cstring>
#include <atomic>
#include "packet_ring.h"

#include <stdio.h>
#include <stdlib.h>
#include <limits.h>
#include <errno.h>
#include <unistd.h>
#include <string.h>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <linux/ip.h>
#include <linux/tcp.h>

#include <signal.h>
#include <time.h>
#include <linux/if_packet.h>
#include <sys/mman.h>

#include <queue>
#include <iostream>
#include <sstream>
#include <system_error>
#include <vector>


//my custom classes
#include "utils/DaemonService.h"
#include "utils/Service.h"

#include "utils/PrintfLogger.h"
#include "utils/SyslogLogger.h"
#include "utils/NullLogger.h"
#include "utils/Logger.h"

#include "utils/Thread.h"
#include "utils/UnixLowLevelSocket.h"
#include "utils/LowLevelSocket.h"

#include "utils/ConfigReader.h"
#include "utils/UnixSemaphore.h"
#include "utils/PlatformFactory.h"

using namespace std;

namespace {
constexpr int maxBufferLenConst = 40 * 1024 * 1024;
}

OutputWakeup::OutputWakeup() {
    if (sem_init(&ready, 0, 0) < 0)
        throw std::system_error(errno, std::generic_category(), "sem_init");
}

OutputWakeup::~OutputWakeup() { sem_destroy(&ready); }

static size_t batchMemory(const PacketBatch &batch) {
  size_t bytes = sizeof(PacketBatch) + batch.capacity() * sizeof(PacketBatch::value_type);
  for (const auto &packet : batch)
    bytes += packet.capacity();
  return bytes;
}

class LegacyBatchQueue {
public:
  explicit LegacyBatchQueue(LegacyReaderSession &session) : session(session) {}

  size_t size() const {
    std::lock_guard<std::mutex> lock(mutex);
    return batches.size();
  }

  size_t available(size_t budget) const {
    std::lock_guard<std::mutex> lock(mutex);
    return budget > bytesInUse ? budget - bytesInUse : 0;
  }

  bool take(PacketBatch &batch, bool &stopped) {
    std::lock_guard<std::mutex> lock(mutex);
    if (batches.empty()) {
      stopped = session.outputStopping;
      return false;
    }
    batch = std::move(batches.front());
    batches.pop();
    return true;
  }

  bool finish(size_t bytes) {
    std::lock_guard<std::mutex> lock(mutex);
    bytesInUse -= bytes;
    return session.outputStopping && batches.empty();
  }

  void publish(PacketBatch &batch, size_t budget, size_t &lost) {
    std::lock_guard<std::mutex> lock(mutex);
    const auto queued = batchMemory(batch);
    if (session.captureStopping || bytesInUse + queued > budget) {
      lost += batch.size();
      return;
    }
    bytesInUse += queued;
    batches.push(std::move(batch));
    session.droppedPackets += lost;
    lost = 0;
    sem_post(&session.outputWakeup.ready);
  }

private:
  LegacyReaderSession &session;
  mutable std::mutex mutex;
  std::queue<PacketBatch> batches;
  size_t bytesInUse = 0; // Includes the batch currently being consumed.
};

LegacyReaderSession::LegacyReaderSession(std::string configPath)
    : configPath(std::move(configPath)), outputQueue(std::make_unique<LegacyBatchQueue>(*this)) {}

LegacyReaderSession::~LegacyReaderSession() {
  stop();
  pthread_cond_destroy(&captureWait);
  pthread_mutex_destroy(&captureWaitMutex);
}

size_t LegacyReaderSession::queuedBatches() const { return outputQueue->size(); }

void LegacyReaderSession::logPacket(const std::string &message) {
  if (logging && logger)
    logger->log(message);
}

//return protocol name from given number
const char * protocol_from_number(int n) {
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

/*
 struct ipheader {
 unsigned char ip_hl :4, ip_v :4;
 unsigned char ip_tos;
 unsigned short int ip_len;
 unsigned short int ip_id;
 unsigned short int ip_off;
 unsigned char ip_ttl;
 unsigned char ip_p;
 unsigned short int ip_sum;
 unsigned int ip_src;
 unsigned int ip_dst;
 };
 */

//print raw packet header data
void LegacyReaderSession::printPacket(const char *data, int len) {
  stringstream os;

  iphdr ip{};
  if (len < int(sizeof(ip)))
    return;
  std::memcpy(&ip, data, sizeof(ip));
  const int header = ip.ihl * 4;
  if (ip.version == 4 && ip.protocol == IPPROTO_TCP && header >= int(sizeof(ip)) &&
      header + int(sizeof(tcphdr)) <= len) {
    tcphdr tcp{};
    std::memcpy(&tcp, data + header, sizeof(tcp));
    os << "ack=" << tcp.ack << " syn=" << tcp.syn << " fin=" << tcp.fin << " psh=" << tcp.psh
       << " urg=" << tcp.urg << " rst=" << tcp.rst << std::endl;
  }
  logPacket(os.str());
}

/*
 *
 * OutputThread wake ups on new data in queue
 *
 */
void OutputThread::run() {
    for (;;) {
        int waitResult;
        do {
          waitResult = sem_wait(&session.outputWakeup.ready);
        } while (waitResult < 0 && errno == EINTR);
        if (waitResult < 0) {
          session.logPacket("Cannot wait for capture output");
          return;
        }
        PacketBatch batch;
        bool stopped = false;
        if (!session.outputQueue->take(batch, stopped)) {
          if (stopped)
            return;
          continue;
        }
        const auto dropped = session.droppedPackets.exchange(0);
        if (dropped)
          session.logPacket("Dropped capture packets: " + std::to_string(dropped));
        session.logPacket("got N=" + PrintfLogger::itos(batch.size()));
        for (size_t i = 0; i < batch.size(); ++i) {
          session.logPacket("Showing packet " + PrintfLogger::itos(i + 1) + " of " +
                            PrintfLogger::itos(batch.size()));
          session.logPacket("size=" + PrintfLogger::itos(batch[i].size()));
          session.printPacket(batch[i].data(), batch[i].size());
        }
        const auto used = batchMemory(batch);
        PacketBatch{}.swap(batch);
        if (session.outputQueue->finish(used))
          return;
    }
}

bool KernelDataReaderThread::prepare() {
    int fd = open(ADS_CAPTURE_DEVICE, O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        perror("open");
        return false;
    }
    size = PacketRingReader::mappingSize(fd, &live);
    if (!size) {
        close(fd);
        session.logPacket("Invalid packet ring size");
        return false;
    }
    char *base = static_cast<char *>(mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0));
    const int mapError = errno;
    close(fd);
    if (base == MAP_FAILED) {
        errno = mapError;
        perror("mmap");
        return false;
    }
    mapping = base;
    PacketRingReader ring(mapping, size / ADS_FRAME_BYTES);
    if (!ring.compatible()) {
      session.logPacket("Incompatible packet ring");
      return false;
    }
    session.logPacket(ADS_CAPTURE_DEVICE " opened");
    return true;
}

KernelDataReaderThread::~KernelDataReaderThread() {
    if (mapping)
        munmap(mapping, size);
}

void KernelDataReaderThread::run() {
    PacketRingReader ring(mapping, size / ADS_FRAME_BYTES);
    __u64 recordedLosses = 0;
    bool seekToLive = live;
    while (!session.captureStopping) {
      PacketBatch batch;
      size_t payloadBytes = 0;
      size_t lost = 0;
      const auto budget = size_t(session.bufferLength.load());
      const auto available = session.outputQueue->available(budget);
      if (const auto observed = ring.publication()) {
        if (seekToLive) {
          ring.skipPublished(*observed);
          recordedLosses = observed->dropped;
          seekToLive = false;
        }
        if (observed->dropped > recordedLosses)
          lost += observed->dropped - recordedLosses;
        recordedLosses = observed->dropped;
        lost += ring.readAvailable(
            *observed, session.captureStopping, [&](const char *packet, int length, AdsCaptureInfo, __u64) {
              const size_t used = sizeof(PacketBatch) + payloadBytes + length;
              const auto limit = available > used ? (available - used) / sizeof(PacketBatch::value_type) : 0;
              if (length < int(sizeof(iphdr)) || std::max(batch.capacity(), batch.size() + 1) > limit) {
                ++lost;
                return;
              }
              if (batch.size() == batch.capacity())
                batch.reserve(std::min(limit, std::max<size_t>(1, batch.capacity() * 2)));
              batch.emplace_back(packet, packet + length);
              payloadBytes += batch.back().capacity();
            });
      }
      if (!batch.empty())
        session.outputQueue->publish(batch, budget, lost);
      session.droppedPackets += lost;
      timespec deadline{};
      clock_gettime(CLOCK_REALTIME, &deadline);
      const int ms = session.pollDelay.load();
      deadline.tv_sec += ms / 1000;
      deadline.tv_nsec += (ms % 1000) * 1000000L;
      deadline.tv_sec += deadline.tv_nsec / 1000000000L;
      deadline.tv_nsec %= 1000000000L;
      pthread_mutex_lock(&session.captureWaitMutex);
      if (!session.captureStopping)
        pthread_cond_timedwait(&session.captureWait, &session.captureWaitMutex, &deadline);
      pthread_mutex_unlock(&session.captureWaitMutex);
    }
}

int LegacyReaderSession::stop() {
  pthread_mutex_lock(&captureWaitMutex);
  captureStopping = true;
  pthread_cond_broadcast(&captureWait);
  pthread_mutex_unlock(&captureWaitMutex);
  if (captureWorker) {
    captureWorker->wait();
    captureWorker.reset();
  }
  outputStopping = true;
  sem_post(&outputWakeup.ready);
  if (outputWorker) {
    outputWorker->wait();
    outputWorker.reset();
  }
  return 0;
}

int LegacyReaderSession::start() {
  outputStopping = false;
  captureStopping = false;
  auto kernel = std::make_unique<KernelDataReaderThread>(*this);
  if (!kernel->prepare())
    return 1;
  captureWorker = std::move(kernel);
  outputWorker = std::make_unique<OutputThread>(*this);
  try {
    outputWorker->start();
    captureWorker->start();
  } catch (const std::system_error &error) {
    logPacket(error.what());
    stop();
    return 1;
  }
  return 0;
}

namespace {
struct LegacyReaderSettings {
  int bufferLength;
  int pollDelay;
  bool logging;
};

std::optional<LegacyReaderSettings> readSettings(const std::string &path) {
  ConfigReader config(path, false);
  if (!config.isOk())
    return std::nullopt;
  std::map<std::string, std::string> properties;
  config.getAllGlobalProperties(properties);
  const auto number = [&](const char *name, int fallback) {
    return properties.count(name) ? config.getGlobalProperty(name, -1) : fallback;
  };
  const auto maximum = number("max_buffer_memory", maxBufferLenConst);
  const auto interval = number("buffer_delay", 100);
  const auto logSetting = config.getGlobalProperty("logging", "on");
  if (maximum < int(sizeof(PacketBatch) + sizeof(iphdr) + sizeof(PacketBatch::value_type)) || interval < 1 ||
      (logSetting != "on" && logSetting != "off"))
    return std::nullopt;
  return LegacyReaderSettings{maximum, interval, logSetting == "on"};
}
} // namespace

int LegacyReaderSession::reload() {
  const auto settings = readSettings(configPath);
  if (!settings)
    return 1;
  bufferLength = settings->bufferLength;
  logging = settings->logging;
  pthread_mutex_lock(&captureWaitMutex);
  pollDelay = settings->pollDelay;
  pthread_cond_broadcast(&captureWait);
  pthread_mutex_unlock(&captureWaitMutex);
  return 0;
}
