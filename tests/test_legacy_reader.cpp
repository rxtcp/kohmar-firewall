#include "LegacyReader/reader.h"
#include "LegacyReader/legacy_reader_service.h"
#include "Capture/packet_ring.h"
#include "Platform/logging/Logger.h"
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
bool monotonicDeadline = false;
bool pauseBeforeCaptureWait = false;
bool captureAboutToWait = false;
long captureDelayMs = -1;
thread_local bool reloadCaller = false;
LegacyReaderSession *session = nullptr;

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
            session->outputStopping = true;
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
    if (session && sem == &session->outputWakeup.ready) {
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
int __real_pthread_mutex_lock(pthread_mutex_t *);

int __wrap_pthread_mutex_lock(pthread_mutex_t *mutex) {
    if (session && mutex == &session->captureWaitMutex && !reloadCaller) {
        std::unique_lock lock(waitMutex);
        if (pauseBeforeCaptureWait) {
            captureAboutToWait = true;
            waitChanged.notify_all();
            waitChanged.wait(lock, [] { return !pauseBeforeCaptureWait; });
        }
    }
    return __real_pthread_mutex_lock(mutex);
}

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
    if (session && condition == &session->captureWait) {
        std::lock_guard<std::mutex> lock(waitMutex);
        if (trackCaptureWait) {
            timespec now{};
            monotonicDeadline = clock_gettime(CLOCK_MONOTONIC, &now) == 0 && deadline->tv_sec >= now.tv_sec &&
                                deadline->tv_sec <= now.tv_sec + 6;
            if (!captureWaiting && monotonicDeadline)
                captureDelayMs =
                    (deadline->tv_sec - now.tv_sec) * 1000 + (deadline->tv_nsec - now.tv_nsec) / 1000000;
            captureWaiting = true;
            waitChanged.notify_all();
        }
    }
    if (session && driveRing && mapped) {
        if (polls == 0 && !ready(2) && !ready(3)) {
            setFrame(mapped, 1, IPPROTO_TCP);
            setCursor(mapped, 1);
        } else if (polls > 0 && !ready(1)) {
            session->captureStopping = true;
        }
        if (++polls == 8)
            session->captureStopping = true;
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
  void init() {
      ownedSession = std::make_unique<LegacyReaderSession>();
      session = ownedSession.get();
  }
  void cleanup() {
      ownedSession.reset();
      session = nullptr;
  }

  void configurationReloadIsLocalToTheReaderSession() {
      QTemporaryDir directory;
      const auto first = directory.filePath("first.conf");
      const auto second = directory.filePath("second.conf");
      QVERIFY(writeFile(first, "max_buffer_memory=8192\nbuffer_delay=12\n"));
      QVERIFY(writeFile(second, "max_buffer_memory=16384\nbuffer_delay=24\n"));

      LegacyReaderSession a(first.toStdString()), b(second.toStdString());
      QCOMPARE(a.reload(), 0);
      QCOMPARE(b.reload(), 0);
      QCOMPARE(a.bufferLength.load(), 8192);
      QCOMPARE(a.pollDelay.load(), 12);
      QCOMPARE(b.bufferLength.load(), 16384);
      QCOMPARE(b.pollDelay.load(), 24);
  }

    void idleConsumerSurvivesAWakeupAndIsJoinedOnStop() {
        session->outputStopping = false;
        QCOMPARE(session->queuedBatches(), size_t(0));
        std::unique_lock<std::mutex> lock(waitMutex);
        waitCalls = 0;
        trackWaits = true;
        OutputThread output(*session);
        output.start();
        const auto waitForCalls = [&](int count) {
            return waitChanged.wait_for(lock, std::chrono::seconds(2), [&] { return waitCalls >= count; });
        };
        bool initiallyWaiting = waitForCalls(1);
        sem_post(&session->outputWakeup.ready);
        bool waitingAgain = waitForCalls(2);
        trackWaits = false;
        lock.unlock();
        session->stop();
        output.wait();
        QVERIFY(initiallyWaiting);
        QVERIFY(waitingAgain);
        QCOMPARE(session->queuedBatches(), size_t(0));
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
        session->logger = &capture;
        session->bufferLength = mappingBytes;
        session->pollDelay = 3;
        driveRing = true;
        session->captureStopping = false;
        KernelDataReaderThread kernel(*session);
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
        QCOMPARE(session->queuedBatches(), size_t(2));

        // The two batches contain three packets and the logger observes both protocols.
        session->outputStopping = false;
        OutputThread output(*session);
        output.run();
        QCOMPARE(capture.packets, 3);
        QCOMPARE(session->queuedBatches(), size_t(0));
        QVERIFY(capture.lines.indexOf("got N=2") < capture.lines.lastIndexOf("got N=1"));
        QCOMPARE(capture.lines.count("ack=0 syn=1 fin=0 psh=0 urg=0 rst=0\n"), 2);
        QVERIFY(capture.lines.contains(""));
        session->logger = nullptr;
    }

    void queuedBatchesShareOneMemoryBudgetEvenWhenNoOutputThreadRuns() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QByteArray frames(mappingBytes, '\0');
        setCursor(frames.data(), 3);
        setFrame(frames.data(), 2, IPPROTO_TCP);
        setFrame(frames.data(), 3, IPPROTO_UDP);
        QVERIFY(writeFile("legacy-ring.fixture", frames));
        session->bufferLength = 180;
        session->pollDelay = 1;
        driveRing = true;
        polls = 0;
        session->droppedPackets = 0;
        session->captureStopping = false;
        KernelDataReaderThread kernel(*session);
        QVERIFY(kernel.prepare());
        kernel.run();
        driveRing = false;
        mapped = nullptr;
        ringFd = -1;
        QCOMPARE(session->queuedBatches(), size_t(1));
        QCOMPARE(session->droppedPackets.load(), size_t(2));
        session->outputStopping = true;
        OutputThread output(*session);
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
        session->bufferLength = mappingBytes;
        session->pollDelay = 1;
        driveRing = true;
        polls = 0;
        session->droppedPackets = 0;
        session->captureStopping = false;
        KernelDataReaderThread kernel(*session);
        QVERIFY(kernel.prepare());
        kernel.run();
        driveRing = false;
        mapped = nullptr;
        ringFd = -1;
        QCOMPARE(session->droppedPackets.load(), size_t(5)); // Four at the producer and one missing slot.
        if (session->queuedBatches()) {
            session->outputStopping = true;
            OutputThread output(*session);
            output.run();
        }
        session->droppedPackets = 0;
    }

    void stoppingCaptureWakesItBeforeALongPollingDelay() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QByteArray frames(mappingBytes, '\0');
        const AdsRingControl control{0, ADS_RING_VERSION, {}};
        std::memcpy(frames.data(), &control, sizeof(control));
        QVERIFY(writeFile("legacy-ring.fixture", frames));
        session->bufferLength = mappingBytes;
        session->pollDelay = 5000;
        {
            std::lock_guard<std::mutex> lock(waitMutex);
            captureWaiting = false;
            monotonicDeadline = false;
            trackCaptureWait = true;
        }
        QCOMPARE(session->start(), 0);
        std::unique_lock<std::mutex> lock(waitMutex);
        const bool waiting = waitChanged.wait_for(lock, std::chrono::seconds(2), [] { return captureWaiting; });
        const bool usesMonotonicClock = monotonicDeadline;
        trackCaptureWait = false;
        lock.unlock();
        QElapsedTimer elapsed;
        elapsed.start();
        QCOMPARE(session->stop(), 0);
        QVERIFY(waiting);
        QVERIFY(usesMonotonicClock);
        QVERIFY(elapsed.elapsed() < 500);
    }

    void reloadBeforeCaptureWaitUsesTheNewDelay() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QByteArray frames(mappingBytes, '\0');
        const AdsRingControl control{0, ADS_RING_VERSION, {}};
        std::memcpy(frames.data(), &control, sizeof(control));
        QVERIFY(writeFile("legacy-ring.fixture", frames));
        QVERIFY(writeFile("readerd.conf", "max_buffer_memory=8192\nbuffer_delay=50\nlogging=off\n"));
        session->configPath = "readerd.conf";
        session->bufferLength = mappingBytes;
        session->pollDelay = 5000;
        std::unique_lock lock(waitMutex);
        captureAboutToWait = false;
        captureWaiting = false;
        captureDelayMs = -1;
        pauseBeforeCaptureWait = true;
        reloadCaller = true;
        lock.unlock();
        const int started = session->start();
        lock.lock();
        const bool reached = started == 0 && waitChanged.wait_for(lock, std::chrono::seconds(2),
                                                                  [] { return captureAboutToWait; });
        lock.unlock();
        const int reloaded = session->reload();
        lock.lock();
        trackCaptureWait = true;
        pauseBeforeCaptureWait = false;
        waitChanged.notify_all();
        const bool waiting =
            waitChanged.wait_for(lock, std::chrono::seconds(2), [] { return captureWaiting; });
        const auto delay = captureDelayMs;
        trackCaptureWait = false;
        lock.unlock();
        session->stop();
        reloadCaller = false;

        QCOMPARE(started, 0);
        QVERIFY(reached);
        QCOMPARE(reloaded, 0);
        QVERIFY(waiting);
        QVERIFY(delay >= 0 && delay < 1000);
    }

    void reloadAppliesAValidConfigurationAndKeepsItAfterAnInvalidFile() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        session->configPath = "readerd.conf";
        const auto config = "sniffer_memory_map_size=8192\nmax_buffer_memory=12000\n"
                            "buffer_delay=75\nlogging=off\n";
        QVERIFY(writeFile(session->configPath.c_str(), config));
        QCOMPARE(session->reload(), 0);
        QCOMPARE(int(session->pollDelay), 75);
        QCOMPARE(int(session->bufferLength), 12000);
        QVERIFY(writeFile(session->configPath.c_str(), "buffer_delay=wrong\n"));
        QVERIFY(session->reload() != 0);
        QCOMPARE(int(session->pollDelay), 75);
        QCOMPARE(int(session->bufferLength), 12000);
    }

  private:
    std::unique_ptr<LegacyReaderSession> ownedSession;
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
