#include "Common/reader.h"
#include "Common/packet_ring.h"
#include "Common/utils/Logger.h"
#include "temporary_files.h"
#include "protocol_labels.h"

#include <QtTest>
#include <cstdarg>
#include <condition_variable>
#include <cstring>
#include <filesystem>
#include <fcntl.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <netinet/in.h>
#include <sys/mman.h>

namespace {
constexpr int frameBytes = 2048;
constexpr int mappingBytes = 4 * frameBytes;
char *mapped = nullptr;
int ringFd = -1;
int polls = 0;
bool driveRing = false;
std::string legacyRoot;

std::mutex waitMutex;
std::condition_variable waitChanged;
int waitCalls = 0;
bool trackWaits = false;
bool trackCaptureWait = false;
bool captureWaiting = false;

void setFrame(char *memory, int slot, int protocol) {
    iphdr ip{};
    ip.version = 4;
    ip.ihl = 5;
    ip.protocol = protocol;
    tcphdr tcp{};
    tcp.syn = 1;
    auto *frame = memory + slot * frameBytes;
    const NewPacketHeader header{1, int(sizeof(ip) + sizeof(tcp))};
    std::memcpy(frame, &header, sizeof(header));
    std::memcpy(frame + sizeof(header), &ip, sizeof(ip));
    std::memcpy(frame + sizeof(header) + sizeof(ip), &tcp, sizeof(tcp));
    const __u64 sequence = slot == 1 ? 4 : slot;
    std::memcpy(frame + ADS_FRAME_SEQUENCE_OFFSET, &sequence, sizeof(sequence));
}

void setCursor(char *memory, int cursor, unsigned losses = 0) {
    const AdsRingControl control{unsigned(cursor), ADS_RING_VERSION, {cursor == 1 ? 4u : 3u, 0}, {losses, 0}};
    std::memcpy(memory, &control, sizeof(control));
}

bool ready(int slot) {
    NewPacketHeader header{};
    std::memcpy(&header, mapped + slot * frameBytes, sizeof(header));
    return header.flagReady != 0;
}

class CaptureLogger : public Logger {
public:
    void log(std::string line) override {
        if (line == "size=40" && ++packets == expectedPackets)
            flagStopOutput = true;
        lines << QString::fromStdString(line);
    }

    QStringList lines;
    int packets = 0;
    int expectedPackets = 3;
};
}

extern "C" {
int __real_sem_wait(sem_t *);
int __wrap_sem_wait(sem_t *sem) {
    if (sem == &outputWakeup.ready) {
        std::lock_guard<std::mutex> lock(waitMutex);
        if (trackWaits) {
            ++waitCalls;
            waitChanged.notify_all();
        }
    }
    return __real_sem_wait(sem);
}
int __real_open(const char *, int, ...);
void *__real_mmap(void *, size_t, int, int, int, off_t);
int __real_pthread_cond_timedwait(pthread_cond_t *, pthread_mutex_t *, const timespec *);

int __wrap_open(const char *path, int flags, ...) {
    std::string redirected;
    if (std::strcmp(path, ADS_CAPTURE_DEVICE) == 0) {
        const auto ringPath = legacyRoot.empty() ? "legacy-ring.fixture" : legacyRoot + "/legacy-ring.fixture";
        ringFd = __real_open(ringPath.c_str(), flags);
        return ringFd;
    }
    if (std::strcmp(path, "/var/run/readerd_worker.pid") == 0)
        redirected = legacyRoot + "/worker.pid";
    if (std::strcmp(path, "/var/run/readerd.pid") == 0)
        redirected = legacyRoot + "/daemon.pid";
    if (!redirected.empty())
        path = redirected.c_str();
    if (!(flags & O_CREAT))
        return __real_open(path, flags);
    va_list arguments;
    va_start(arguments, flags);
    const auto mode = va_arg(arguments, mode_t);
    va_end(arguments);
    return __real_open(path, flags, mode);
}

void *__wrap_mmap(void *address, size_t length, int prot, int flags, int fd, off_t offset) {
    auto *result = __real_mmap(address, length, prot, flags, fd, offset);
    if (driveRing && result != MAP_FAILED && fd == ringFd)
        mapped = static_cast<char *>(result);
    return result;
}

int __wrap_pthread_cond_timedwait(pthread_cond_t *condition, pthread_mutex_t *mutex,
                                 const timespec *deadline) {
    if (condition == &captureWait) {
        std::lock_guard<std::mutex> lock(waitMutex);
        if (trackCaptureWait) {
            captureWaiting = true;
            waitChanged.notify_all();
        }
    }
    if (driveRing && mapped) {
        if (polls == 0 && !ready(2) && !ready(3)) {
            setFrame(mapped, 1, IPPROTO_TCP);
            setCursor(mapped, 1);
        } else if (polls > 0 && !ready(1)) {
            flagStopKernelReader = true;
        }
        if (++polls == 8)
            flagStopKernelReader = true;
    }
    return __real_pthread_cond_timedwait(condition, mutex, deadline);
}

pid_t __real_fork();
pid_t __wrap_fork() {
    if (std::getenv("KOHMAR_TEST_REAL_DAEMON"))
        return __real_fork();
    errno = EAGAIN;
    return -1;
}
}


class LegacyReaderTest : public QObject {
    Q_OBJECT

private slots:
    void idleConsumerSurvivesAWakeupAndIsJoinedOnStop() {
        flagStopOutput = false;
        QCOMPARE(queuedLegacyBatches(), size_t(0));
        std::unique_lock<std::mutex> lock(waitMutex);
        waitCalls = 0;
        trackWaits = true;
        OutputThread output;
        output.start();
        const auto waitForCalls = [&](int count) {
            return waitChanged.wait_for(lock, std::chrono::seconds(2), [&] { return waitCalls >= count; });
        };
        bool initiallyWaiting = waitForCalls(1);
        sem_post(&outputWakeup.ready);
        bool waitingAgain = waitForCalls(2);
        trackWaits = false;
        lock.unlock();
        ReaderDaemonStopWork();
        output.wait();
        QVERIFY(initiallyWaiting);
        QVERIFY(waitingAgain);
        QCOMPARE(queuedLegacyBatches(), size_t(0));
    }

    void protocolNumbersMapToLegacyLabels() {
        for (const auto &entry : protocolLabels)
            QCOMPARE(QByteArray(protocol_from_number(entry.first)), QByteArray(entry.second));
    }

    void mappedWorkerEmitsBatchesInOrderAcrossTheRingBoundary() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QByteArray frames(mappingBytes, '\0');
        setCursor(frames.data(), 3);
        setFrame(frames.data(), 2, IPPROTO_TCP);
        setFrame(frames.data(), 3, IPPROTO_UDP);
        QVERIFY(writeFile("legacy-ring.fixture", frames));

        CaptureLogger capture;
        logger = &capture;
        bufferLength = mappingBytes;
        delay = 3;
        driveRing = true;
        flagStopKernelReader = false;
        KernelDataReaderThread kernel;
        QVERIFY(kernel.prepare());
        kernel.run();
        driveRing = false;

        const QByteArray contents = readFile("legacy-ring.fixture");
        QCOMPARE(contents.size(), mappingBytes);
        for (int slot = 1; slot < 4; ++slot) {
            NewPacketHeader header{};
            std::memcpy(&header, contents.constData() + slot * frameBytes, sizeof(header));
            QCOMPARE(header.flagReady, 0);
        }
        mapped = nullptr;
        ringFd = -1;
        QCOMPARE(queuedLegacyBatches(), size_t(2));

        // The two batches contain three packets and the debug logger observes both protocols.
        flagStopOutput = false;
        OutputThread output;
        output.run();
        QCOMPARE(capture.packets, 3);
        QCOMPARE(queuedLegacyBatches(), size_t(0));
        QVERIFY(capture.lines.indexOf("got N=2") < capture.lines.lastIndexOf("got N=1"));
        QCOMPARE(capture.lines.count("ack=0 syn=1 fin=0 psh=0 urg=0 rst=0\n"), 2);
        QVERIFY(capture.lines.contains(""));
        logger = nullptr;
    }

    void queuedBatchesShareOneMemoryBudgetEvenWhenNoOutputThreadRuns() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QByteArray frames(mappingBytes, '\0');
        setCursor(frames.data(), 3);
        setFrame(frames.data(), 2, IPPROTO_TCP);
        setFrame(frames.data(), 3, IPPROTO_UDP);
        QVERIFY(writeFile("legacy-ring.fixture", frames));
        bufferLength = 180;
        delay = 1;
        driveRing = true;
        polls = 0;
        droppedLegacyPackets = 0;
        flagStopKernelReader = false;
        KernelDataReaderThread kernel;
        QVERIFY(kernel.prepare());
        kernel.run();
        driveRing = false;
        mapped = nullptr;
        ringFd = -1;
        QCOMPARE(queuedLegacyBatches(), size_t(1));
        QCOMPARE(droppedLegacyPackets.load(), size_t(2));
        flagStopOutput = true;
        OutputThread output;
        output.run();
    }

    void legacyReaderCountsProducerLossBeforeAnyFurtherCapturedPacket() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QByteArray frames(mappingBytes, '\0');
        setCursor(frames.data(), 3, 4);
        setFrame(frames.data(), 2, IPPROTO_TCP);
        setFrame(frames.data(), 3, IPPROTO_UDP);
        QVERIFY(writeFile("legacy-ring.fixture", frames));
        bufferLength = mappingBytes;
        delay = 1;
        driveRing = true;
        polls = 0;
        droppedLegacyPackets = 0;
        flagStopKernelReader = false;
        KernelDataReaderThread kernel;
        QVERIFY(kernel.prepare());
        kernel.run();
        driveRing = false;
        mapped = nullptr;
        ringFd = -1;
        QCOMPARE(droppedLegacyPackets.load(), size_t(5)); // Four at the producer and one missing slot.
        if (queuedLegacyBatches()) {
            flagStopOutput = true;
            OutputThread output;
            output.run();
        }
        droppedLegacyPackets = 0;
    }

    void stoppingCaptureWakesItBeforeALongPollingDelay() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QByteArray frames(mappingBytes, '\0');
        const AdsRingControl control{0, ADS_RING_VERSION, {}};
        std::memcpy(frames.data(), &control, sizeof(control));
        QVERIFY(writeFile("legacy-ring.fixture", frames));
        bufferLength = mappingBytes;
        delay = 5000;
        {
            std::lock_guard<std::mutex> lock(waitMutex);
            captureWaiting = false;
            trackCaptureWait = true;
        }
        QCOMPARE(ReaderDaemonWork(), 0);
        std::unique_lock<std::mutex> lock(waitMutex);
        const bool waiting = waitChanged.wait_for(lock, std::chrono::seconds(2), [] { return captureWaiting; });
        trackCaptureWait = false;
        lock.unlock();
        QElapsedTimer elapsed;
        elapsed.start();
        QCOMPARE(ReaderDaemonStopWork(), 0);
        QVERIFY(waiting);
        QVERIFY(elapsed.elapsed() < 500);
    }

    void reloadAppliesAValidConfigurationAndKeepsItAfterAnInvalidFile() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        pathToConfig = "readerd.conf";
        const auto config = "sniffer_memory_map_size=8192\nmax_buffer_memory=12000\n"
                            "buffer_delay=75\nlogging=off\n";
        QVERIFY(writeFile(pathToConfig.c_str(), config));
        QCOMPARE(ReaderDaemonRereadConfig(), 0);
        QCOMPARE(int(delay), 75);
        QCOMPARE(int(bufferLength), 12000);
        QVERIFY(writeFile(pathToConfig.c_str(), "buffer_delay=wrong\n"));
        QVERIFY(ReaderDaemonRereadConfig() != 0);
        QCOMPARE(int(delay), 75);
        QCOMPARE(int(bufferLength), 12000);
    }
};

int main(int argc, char **argv) {
    if (argc > 1 && std::strcmp(argv[1], "--legacy-run") == 0) {
        legacyRoot = std::filesystem::current_path();
        return reader(argc - 1, argv + 1);
    }
    QCoreApplication app(argc, argv);
    LegacyReaderTest test;
    return QTest::qExec(&test, argc, argv);
}
#include "test_legacy_reader.moc"
