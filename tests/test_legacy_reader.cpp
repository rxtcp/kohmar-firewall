#include "Common/reader.h"
#include "temporary_files.h"
#include "protocol_labels.h"

#include <QtTest>
#include <cstdarg>
#include <condition_variable>
#include <cstring>

namespace {
constexpr int frameBytes = 2048;
constexpr int mappingBytes = 4 * frameBytes;
char *mapped = nullptr;
int ringFd = -1;
int polls = 0;
bool driveRing = false;

std::mutex waitMutex;
std::condition_variable waitChanged;
int waitCalls = 0;
bool trackWaits = false;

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

void setCursor(char *memory, int cursor) {
    const AdsRingControl control{unsigned(cursor), ADS_RING_VERSION, cursor == 1 ? 4u : 3u};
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
    if (std::strcmp(path, ADS_CAPTURE_DEVICE) == 0) {
        ringFd = __real_open("legacy-ring.fixture", flags);
        return ringFd;
    }
    if (std::strcmp(path, "/var/run/readerd_worker.pid") == 0)
        path = "worker.pid";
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

pid_t __wrap_fork() {
    errno = EAGAIN;
    return -1;
}

int __wrap_kill(pid_t pid, int signal) {
    std::cout << "signal " << signal << " to " << pid << std::endl;
    return 0;
}
}


class LegacyReaderTest : public QObject {
    Q_OBJECT

private slots:
    void idleConsumerSurvivesAWakeupAndIsJoinedOnStop() {
        flagStopOutput = false;
        QVERIFY(outputQueue.empty());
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
        QVERIFY(outputQueue.empty());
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
        mmapBufSize = mappingBytes;
        delay = 3;
        driveRing = true;
        flagStopKernelReader = false;
        needPauseKernelReader = true;
        KernelDataReaderThread kernel;
        kernel.run();
        driveRing = false;
        needPauseKernelReader = false;

        const QByteArray contents = readFile("legacy-ring.fixture");
        QCOMPARE(contents.size(), mappingBytes);
        for (int slot = 1; slot < 4; ++slot) {
            NewPacketHeader header{};
            std::memcpy(&header, contents.constData() + slot * frameBytes, sizeof(header));
            QCOMPARE(header.flagReady, 0);
        }
        mapped = nullptr;
        ringFd = -1;
        QCOMPARE(outputQueue.size(), size_t(2));

        // The two batches contain three packets and the debug logger observes both protocols.
        flagStopOutput = false;
        OutputThread output;
        output.run();
        QCOMPARE(capture.packets, 3);
        QVERIFY(outputQueue.empty());
        QVERIFY(capture.lines.indexOf("got N=2") < capture.lines.lastIndexOf("got N=1"));
        QCOMPARE(capture.lines.count("ack=0 syn=1 fin=0 psh=0 urg=0 rst=0\n"), 2);
        QVERIFY(capture.lines.contains(""));
        logger = nullptr;
    }

    void rereadReportsSuccess() {
        QCOMPARE(ReaderDaemonRereadConfig(), 0);
    }
};

int main(int argc, char **argv) {
    if (argc > 1 && std::strcmp(argv[1], "--legacy-run") == 0) {
        // Worker exit must be able to flush output while console input is blocked.
        std::ios::sync_with_stdio(false);
        PrintfLogger serviceLogger;
        DaemonService::sysLogger = &serviceLogger;
        return reader(argc - 1, argv + 1);
    }
    QCoreApplication app(argc, argv);
    LegacyReaderTest test;
    return QTest::qExec(&test, argc, argv);
}
#include "test_legacy_reader.moc"
