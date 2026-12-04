#include "reader.h"
#include <algorithm>
#include <memory>
#include <mutex>
#include <semaphore.h>
#include <cstring>
#include <atomic>
#include "../config.h"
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

//-------------------------
//some global data
//-------------------------
const int maxBufferLenConst = 20 * 1024 * 1024 * 2; //20mb/s
std::atomic<int> bufferLength{0};
std::atomic<int> delay{100};
static std::atomic<bool> logging{true};
Logger *logger = nullptr;

string pathToConfig; //need for daemons

std::atomic<bool> flagStopOutput{false}, flagStopKernelReader{false};

std::queue<PacketBatch> outputQueue;
std::mutex outputMutex;
size_t outputBytes = 0;
std::atomic<size_t> droppedLegacyPackets{0};
OutputWakeup outputWakeup;

OutputWakeup::OutputWakeup() {
    if (sem_init(&ready, 0, 0) < 0)
        throw std::system_error(errno, std::generic_category(), "sem_init");
}

OutputWakeup::~OutputWakeup() { sem_destroy(&ready); }

pthread_mutex_t captureWaitMutex = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t captureWait = PTHREAD_COND_INITIALIZER;

size_t batchMemory(const PacketBatch &batch) {
    size_t bytes = sizeof(PacketBatch) + batch.capacity() * sizeof(PacketBatch::value_type);
    for (const auto &packet : batch)
        bytes += packet.capacity();
    return bytes;
}

void logPacket(const std::string &message) {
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
void print_packet(const char* data, int len) {
    stringstream os;

    iphdr ip{};
    if (len < int(sizeof(ip))) return;
    std::memcpy(&ip, data, sizeof(ip));
    const int header = ip.ihl * 4;
    if (ip.version == 4 && ip.protocol == IPPROTO_TCP && header >= int(sizeof(ip)) &&
        header + int(sizeof(tcphdr)) <= len) {
        tcphdr tcp{};
        std::memcpy(&tcp, data + header, sizeof(tcp));
        os << "ack=" << tcp.ack << " syn=" << tcp.syn << " fin=" << tcp.fin
           << " psh=" << tcp.psh << " urg=" << tcp.urg << " rst=" << tcp.rst << std::endl;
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
            waitResult = sem_wait(&outputWakeup.ready);
        } while (waitResult < 0 && errno == EINTR);
        if (waitResult < 0) {
            logPacket("Cannot wait for capture output");
            return;
        }
        PacketBatch batch;
        {
            std::lock_guard<std::mutex> lock(outputMutex);
            if (outputQueue.empty()) {
                if (flagStopOutput) return;
                continue;
            }
            batch = std::move(outputQueue.front());
            outputQueue.pop();
        }
        const auto dropped = droppedLegacyPackets.exchange(0);
        if (dropped)
            logPacket("Dropped capture packets: " + std::to_string(dropped));
        logPacket("got N=" + PrintfLogger::itos(batch.size()));
        for (size_t i = 0; i < batch.size(); ++i) {
            logPacket("Showing packet " + PrintfLogger::itos(i + 1) + " of " + PrintfLogger::itos(batch.size()));
            logPacket("size=" + PrintfLogger::itos(batch[i].size()));
            print_packet(batch[i].data(), batch[i].size());
        }
        const auto used = batchMemory(batch);
        PacketBatch{}.swap(batch);
        std::lock_guard<std::mutex> lock(outputMutex);
        outputBytes -= used;
        if (flagStopOutput && outputQueue.empty())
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
        logPacket("Invalid packet ring size");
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
        logPacket("Incompatible packet ring");
        return false;
    }
    logPacket(ADS_CAPTURE_DEVICE " opened");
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
    while (!flagStopKernelReader) {
        PacketBatch batch;
        size_t payloadBytes = 0;
        size_t lost = 0;
        const auto budget = size_t(bufferLength.load());
        size_t available;
        {
            std::lock_guard<std::mutex> lock(outputMutex);
            available = budget > outputBytes ? budget - outputBytes : 0;
        }
        if (const auto observed = ring.publication()) {
            if (seekToLive) {
                ring.skipPublished(*observed);
                recordedLosses = observed->dropped;
                seekToLive = false;
            }
            if (observed->dropped > recordedLosses)
                lost += observed->dropped - recordedLosses;
            recordedLosses = observed->dropped;
            lost += ring.readAvailable(*observed, flagStopKernelReader,
                                       [&](const char *packet, int length, AdsCaptureInfo, __u64) {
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
        if (!batch.empty()) {
            std::lock_guard<std::mutex> lock(outputMutex);
            const auto queued = batchMemory(batch);
            if (!flagStopKernelReader && outputBytes + queued <= budget) {
                outputBytes += queued;
                outputQueue.push(std::move(batch));
                droppedLegacyPackets += lost;
                lost = 0;
                sem_post(&outputWakeup.ready);
            } else {
                lost += batch.size();
            }
        }
        droppedLegacyPackets += lost;
        timespec deadline{};
        clock_gettime(CLOCK_REALTIME, &deadline);
        const int ms = delay.load();
        deadline.tv_sec += ms / 1000;
        deadline.tv_nsec += (ms % 1000) * 1000000L;
        deadline.tv_sec += deadline.tv_nsec / 1000000000L;
        deadline.tv_nsec %= 1000000000L;
        pthread_mutex_lock(&captureWaitMutex);
        if (!flagStopKernelReader)
            pthread_cond_timedwait(&captureWait, &captureWaitMutex, &deadline);
        pthread_mutex_unlock(&captureWaitMutex);
    }
}

std::unique_ptr<OutputThread> outputThread;
std::unique_ptr<KernelDataReaderThread> kernelThread;

int ReaderDaemonStopWork() {
    pthread_mutex_lock(&captureWaitMutex);
    flagStopKernelReader = true;
    pthread_cond_broadcast(&captureWait);
    pthread_mutex_unlock(&captureWaitMutex);
    if (kernelThread) {
        kernelThread->wait();
        kernelThread.reset();
    }
    flagStopOutput = true;
    sem_post(&outputWakeup.ready);
    if (outputThread) {
        outputThread->wait();
        outputThread.reset();
    }
    return 0;
}

int ReaderDaemonWork() {
    flagStopOutput = false;
    flagStopKernelReader = false;
    auto kernel = std::make_unique<KernelDataReaderThread>();
    if (!kernel->prepare())
        return 1;
    kernelThread = std::move(kernel);
    outputThread = std::make_unique<OutputThread>();
    try {
        outputThread->start();
        kernelThread->start();
    } catch (const std::system_error &error) {
        logPacket(error.what());
        ReaderDaemonStopWork();
        return 1;
    }
    return 0;
}

int ReaderDaemonRereadConfig() {
    ConfigReader config(pathToConfig, false);
    if (!config.isOk())
        return 1;
    std::map<std::string, std::string> properties;
    config.getAllGlobalProperties(properties);
    const auto number = [&](const char *name, int fallback) {
        return properties.count(name) ? config.getGlobalProperty(name, -1) : fallback;
    };
    const auto maximum = number("max_buffer_memory", maxBufferLenConst);
    const auto interval = number("buffer_delay", 100);
    const auto logSetting = config.getGlobalProperty("logging", "on");
    if (maximum < int(sizeof(PacketBatch) + sizeof(iphdr) + sizeof(PacketBatch::value_type)) ||
        interval < 1 ||
        (logSetting != "on" && logSetting != "off"))
        return 1;
    bufferLength = maximum;
    logging = logSetting == "on";
    pthread_mutex_lock(&captureWaitMutex);
    delay = interval;
    pthread_cond_broadcast(&captureWait);
    pthread_mutex_unlock(&captureWaitMutex);
    return 0;
}



int reader(int argc, char **argv) {
    const std::string action = argc == 2 ? argv[1] : "daemon";
    if (argc > 2 || (action != "daemon" && action != "console" && action != "stop" && action != "reconfig")) {
        std::cerr << "Usage: reader [daemon|console|stop|reconfig]\n";
        return 2;
    }

    DaemonService daemon;
    daemon.setName("readerd");
    if (action == "stop" || action == "reconfig") {
        try {
            if (action == "stop")
                daemon.stop();
            else
                daemon.sendUserSignalToWorker();
        } catch (const ServiceException &error) {
            std::cout << error.what() << '\n';
            return 1;
        }
        std::cout << (action == "stop" ? "Stop requested" : "Reload requested") << '\n';
        return 0;
    }

    char path[PATH_MAX];
    if (!realpath("readerd.conf", path)) {
        perror("find config path");
        return 1;
    }
    pathToConfig = path;
    std::cout << "Config reading..." << std::endl;
    if (ReaderDaemonRereadConfig() != 0) {
        std::cerr << "Invalid readerd.conf\n";
        return 1;
    }
    if (action == "console") {
        PrintfLogger console;
        logger = &console;
        if (ReaderDaemonWork() != 0) {
            logger = nullptr;
            return 1;
        }
        int input;
        std::cin >> input;
        ReaderDaemonStopWork();
        logger = nullptr;
        return 0;
    }

    SyslogLogger service;
    service.setName("readerd");
    logger = &service;
    daemon.setLogger(logger);
    try {
        daemon.setup();
        return daemon.startWithMonitoring(ReaderDaemonWork, ReaderDaemonStopWork, ReaderDaemonRereadConfig);
    } catch (const ServiceException &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
