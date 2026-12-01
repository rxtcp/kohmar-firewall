#include <algorithm>
#include <memory>
#include <mutex>
#include <semaphore.h>
#include <cstring>
#include <atomic>
#include "../config.h"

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
int bufferLength = 0;
static long mmapBufSize = 0;
static int delay; //buffer's delay in ms
static Logger *logger; //logger for logging

string pathToConfig; //need for daemons

static UnixSemaphore sem_pause_kernel_reader;
std::atomic<bool> needPauseKernelReader{false};
std::atomic<bool> flagStopOutput{false}, flagStopKernelReader{false};

struct NewPacketHeader {
    int flagReady;
    int size;
};

using PacketBatch = std::vector<std::vector<char>>;
std::queue<PacketBatch> outputQueue;
std::mutex outputMutex;
struct OutputWakeup {
    sem_t ready;
    OutputWakeup() { sem_init(&ready, 0, 0); }
    ~OutputWakeup() { sem_destroy(&ready); }
} outputWakeup;

pthread_mutex_t mutex_kernel_reader_paused = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t cond_kernel_reader_paused = PTHREAD_COND_INITIALIZER;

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
    logger->log(os.str());
}


/*
 *
 * OutputThread wake ups on new data in queue
 *
 */
class OutputThread : public Thread {
public:
    void run() override {
        for (;;) {
            while (sem_wait(&outputWakeup.ready) < 0 && errno == EINTR) {}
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
            logger->log("got N=" + PrintfLogger::itos(batch.size()));
            for (size_t i = 0; i < batch.size(); ++i) {
                logger->log("Showing packet " + PrintfLogger::itos(i + 1) + " of " + PrintfLogger::itos(batch.size()));
                logger->log("size=" + PrintfLogger::itos(batch[i].size()));
                print_packet(batch[i].data(), batch[i].size());
            }
            if (flagStopOutput) {
                std::lock_guard<std::mutex> lock(outputMutex);
                if (outputQueue.empty()) return;
            }
        }
    }
};

class KernelDataReaderThread : public Thread {
public:
    void run() override {
        const int frameSize = 2048;
        const long size = mmapBufSize / 4096 * 4096;
        if (size < 4096 || bufferLength < int(sizeof(iphdr))) {
            logger->log("Invalid packet buffer configuration");
            return;
        }
        int fd = open("/dev/sniffer_mmap", O_RDWR | O_SYNC);
        if (fd < 0) { perror("open"); exit(-1); }
        char *base = static_cast<char *>(mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0));
        const int mapError = errno;
        close(fd);
        if (base == MAP_FAILED) { errno = mapError; perror("mmap"); exit(1); }
        const auto unmap = [size](char *data) { munmap(data, size); };
        std::unique_ptr<char, decltype(unmap)> mapping(base, unmap);
        logger->log("/dev/sniffer_mmap opened");
        const int slots = size / frameSize;
        int last = 0;
        pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
        pthread_cond_t condition = PTHREAD_COND_INITIALIZER;
        while (!flagStopKernelReader) {
            if (needPauseKernelReader) {
                pthread_mutex_lock(&mutex_kernel_reader_paused);
                pthread_cond_signal(&cond_kernel_reader_paused);
                pthread_mutex_unlock(&mutex_kernel_reader_paused);
                sem_pause_kernel_reader.wait();
                sem_pause_kernel_reader.post();
            }
            const int head = __atomic_load_n(reinterpret_cast<int *>(base), __ATOMIC_ACQUIRE);
            PacketBatch batch;
            size_t bytes = 0;
            if (head > 0 && head < slots) {
                const auto frameAt = [&](int slot) {
                    return reinterpret_cast<NewPacketHeader *>(base + slot * frameSize);
                };
                if (head != last || __atomic_load_n(&frameAt(head)->flagReady, __ATOMIC_ACQUIRE) == 1) {
                    do {
                        last = last + 1 < slots ? last + 1 : 1;
                        auto *frame = frameAt(last);
                        int ready = 1;
                        if (!__atomic_compare_exchange_n(&frame->flagReady, &ready, 2, false,
                                                         __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) continue;
                        const int length = frame->size;
                        if (length >= int(sizeof(iphdr)) && length <= 2000 &&
                            bytes + length <= size_t(bufferLength)) {
                            const char *packet = reinterpret_cast<const char *>(frame + 1);
                            batch.emplace_back(packet, packet + length);
                            bytes += length;
                        }
                        __atomic_store_n(&frame->flagReady, 0, __ATOMIC_RELEASE);
                    } while (last != head);
                }
            }
            if (!batch.empty()) {
                std::lock_guard<std::mutex> lock(outputMutex);
                if (!flagStopKernelReader) {
                    outputQueue.push(std::move(batch));
                    sem_post(&outputWakeup.ready);
                }
            }
            timespec deadline{};
            clock_gettime(CLOCK_REALTIME, &deadline);
            const int ms = std::max(1, delay);
            deadline.tv_sec += ms / 1000;
            deadline.tv_nsec += (ms % 1000) * 1000000L;
            deadline.tv_sec += deadline.tv_nsec / 1000000000L;
            deadline.tv_nsec %= 1000000000L;
            pthread_mutex_lock(&mutex);
            pthread_cond_timedwait(&condition, &mutex, &deadline);
            pthread_mutex_unlock(&mutex);
        }
        pthread_mutex_destroy(&mutex);
        pthread_cond_destroy(&condition);
    }
};

int ReaderDaemonStopWork() {
    flagStopKernelReader = true;
    flagStopOutput = true;
    sem_post(&outputWakeup.ready);
    return 0;
}

int ReaderDaemonWork() {
    flagStopOutput = false;
    flagStopKernelReader = false;
    OutputThread output;
    KernelDataReaderThread kernel;
    output.start();
    kernel.start();
    int input;
    cin >> input;
    ReaderDaemonStopWork();
    kernel.wait();
    output.wait();
    return 0;
}

int ReaderDaemonRereadConfig() {

    return 0;
}



int reader(int argc, char** argv) {

    string daemonName = "readerd";

    signal(SIGPIPE, SIG_IGN); //ignore SIGPIPE for send() error recovery

    cout << "Backend for send data from sniffer to remote" << endl << endl;
    cout << "see tcreaderd.conf for setup" << endl;

//know path
    char pathbuf[PATH_MAX + 1];
    char *pathres = realpath("./readerd.conf", pathbuf);
    if (!pathres) {
        perror("find config path");
        exit(1);
    }
    pathToConfig = (string) pathbuf;

    bool isDaemon = true;

    if (argc == 2) {

        if (!strcmp(argv[1], "console"))
            isDaemon = false;

        if (!strcmp(argv[1], "stop")) {
            cout << "Stopping daemon..." << endl;
            DaemonService *daemon = (DaemonService *) PlatformFactory::getInstance()->createService();
            daemon->setName(daemonName);
            try {
                daemon->stopWorker();
            } catch (ServiceException ex) {
                cout << "Stop exception :" << ex.what() << endl;
                exit(1);
            }
            cout << "Stop ok" << endl;
            exit(0);
        }
        if (!strcmp(argv[1], "reconfig")) {

            cout << "Sending reconfig signal to daemon..." << endl;
            DaemonService *daemon = (DaemonService *) PlatformFactory::getInstance()->createService();
            daemon->setName(daemonName);
            try {
                daemon->sendUserSignalToWorker();
            } catch (ServiceException ex) {
                cout << "send signal exception :" << ex.what() << endl;
                exit(1);
            }
            cout << "Send ok" << endl;
            exit(0);
        }

    }
//-----------------
    cout << "Config reading..." << endl;

    ConfigReader cfgReader(pathToConfig, true);
    if (!cfgReader.isOk()) {
        cout << "Bad config, not started. " << endl;
        return 1;
    }

    bufferLength = cfgReader.getGlobalProperty("max_buffer_memory", maxBufferLenConst);
  
    string islog = cfgReader.getGlobalProperty("logging", "on");

    if (islog == "on")
        logger = new PrintfLogger();
    else
        logger = new NullLogger();

    delay = cfgReader.getGlobalProperty("buffer_delay", 100);

    mmapBufSize = cfgReader.getGlobalProperty("sniffer_memory_map_size", 0);

    if (isDaemon) {
        //demonize

        logger->log("Switch to daemon state now (see syslog for output)...");

        if (islog == "on") {
            delete logger;
            logger = new SyslogLogger();
        }

        DaemonService *daemon = (DaemonService *) PlatformFactory::getInstance()->createService();
        daemon->setName(daemonName);
        logger->setName(daemonName);
        daemon->setLogger(logger);
        logger->log("Setup daemon...");

        try {
            daemon->setup();
        } catch (ServiceException ex) {
            logger->log(ex.what());
            exit(1);
        }

        logger->log("Start with monitoring...");
        daemon->startWithMonitoring(ReaderDaemonWork, ReaderDaemonStopWork, ReaderDaemonRereadConfig);
    } else {
    	//no daemon
        ReaderDaemonWork();

    }

    return 0;
} 
