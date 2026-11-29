#include "Common/packsreceiver.h"
#include "receiver_files.h"

#include <QApplication>
#include <QElapsedTimer>
#include <QSemaphore>
#include <QUdpSocket>

#include <array>
#include <atomic>
#include <cmath>
#include <cstdarg>
#include <cstring>

namespace {
constexpr int ringSize = 8192;
constexpr int frameSize = 2048;
constexpr char ringDevice[] = "/dev/ads_sniff_mmap";
constexpr char ringFile[] = "ring.fixture";

enum class Device { File, Missing, ReadOnly, Kernel };
enum class Mapping { Pending, OpenFailed, MapFailed, Ready };

Device device = Device::File;
std::atomic<Mapping> mapping{Mapping::Pending};
QSemaphore consumerWaiting;
int ringDescriptor = -1;

class ReceiverTest {
public:
    int run() {
        TemporaryWorkingDirectory directory;
        QByteArray settings = receiverSettings;
        settings.replace("flow_packs_max_count=20", "flow_packs_max_count=2");
        if (!directory.enter() || !writeReceiverFiles(settings)
            || !writeFile("readerd.conf", "max_buffer_memory=8192\n"
                                         "sniffer_memory_map_size=8192\n"
                                         "buffer_delay=5\nlogging=off\n"))
            return fail("could not create receiver files");
        if ((device == Device::File || device == Device::ReadOnly) && !writeRing())
            return fail("could not create ring file");

        if (device == Device::Kernel && !clearLiveRing())
            return fail("could not clear previously captured frames");

        std::srand(1729);
        // The receiver's workers have process lifetime. This test runs in its own process.
        auto *receiver = new PacksReceiver();
        receiver->start();
        receiver->wait();
        if (!waitFor([&] { return mapping.load() != Mapping::Pending; }))
            return fail("the receiver did not try to map the device");

        if (device == Device::Missing)
            return checkUnavailable(*receiver, Mapping::OpenFailed);
        if (device == Device::ReadOnly)
            return checkUnavailable(*receiver, Mapping::MapFailed);
        if (mapping.load() != Mapping::Ready)
            return fail("ring mapping failed");
        return device == Device::Kernel ? checkLoopback(*receiver) : checkPackets(*receiver);
    }

private:
    template <typename Predicate>
    static bool waitFor(Predicate predicate, int timeoutMs = 1500) {
        QElapsedTimer elapsed;
        elapsed.start();
        do {
            if (predicate())
                return true;
            QThread::msleep(2);
        } while (elapsed.elapsed() < timeoutMs);
        return false;
    }

    static int fail(const char *description) {
        qCritical() << description;
        return 1;
    }

    static bool writeRing() {
        QByteArray bytes(ringSize, '\0');
        const int head = 3;
        std::memcpy(bytes.data(), &head, sizeof(head));
        for (int slot : {2, 3}) {
            iphdr ip{};
            ip.version = 4;
            ip.ihl = 5;
            ip.protocol = IPPROTO_TCP;
            ip.tot_len = htons(sizeof(iphdr) + sizeof(tcphdr));
            ip.saddr = inet_addr(slot == 2 ? "10.0.0.8" : "192.168.64.3");
            ip.daddr = inet_addr(slot == 2 ? "192.168.64.3" : "10.0.0.8");
            tcphdr tcp{};
            tcp.source = htons(slot == 2 ? 80 : 51000);
            tcp.dest = htons(slot == 2 ? 51000 : 80);
            tcp.doff = 5;
            tcp.syn = slot == 2;
            tcp.ack = slot == 3;

            auto *frame = bytes.data() + slot * frameSize;
            const NewPacketHeader header{1, int(sizeof(ip) + sizeof(tcp))};
            std::memcpy(frame, &header, sizeof(header));
            std::memcpy(frame + sizeof(header), &ip, sizeof(ip));
            std::memcpy(frame + sizeof(header) + sizeof(ip), &tcp, sizeof(tcp));
        }
        return writeFile(ringFile, bytes);
    }

    static bool clearLiveRing() {
        QFile file(ringDevice);
        if (!file.open(QIODevice::ReadWrite))
            return false;
        auto *bytes = file.map(0, ringSize);
        if (!bytes)
            return false;
        const int consumed = 0;
        for (int offset = frameSize; offset < ringSize; offset += frameSize)
            std::memcpy(bytes + offset, &consumed, sizeof(consumed));
        return file.unmap(bytes);
    }

    static int checkUnavailable(PacksReceiver &receiver, Mapping expected) {
        AnomalyNodeTCP tcp{};
        AnomalyNodeFlow flow{};
        if (mapping.load() != expected || receiver.getTcpAnomalyFromQueue(&tcp)
            || receiver.getFlowAnomalyFromQueue(&flow))
            return fail("an unavailable ring must produce no anomalies");
        return 0;
    }

    static int checkPackets(PacksReceiver &receiver) {
        // The training fixture alternates '1' and '2'; gamma is 0.0001 over 256 symbols.
        const double firstScore = -std::log(0.4873);
        const std::array<double, 2> expected{firstScore, firstScore - std::log(0.9745)};
        for (const double score : expected) {
            AnomalyNodeTCP tcp{};
            if (!waitFor([&] { return receiver.getTcpAnomalyFromQueue(&tcp); }))
                return fail("missing TCP anomaly from mapped frame");
            std::unique_ptr<char[]> states(tcp.states);
            if (tcp.src_ip != inet_addr("10.0.0.8") || tcp.dest_ip != inet_addr("192.168.64.3")
                || tcp.src_port != 80 || tcp.dest_port != 51000
                || std::abs(tcp.anomaly - score) > 1e-10 || QByteArray(states.get()) != "")
                return fail("unexpected TCP tuple, state string or score");
        }

        AnomalyNodeFlow flow{};
        if (!waitFor([&] { return receiver.getFlowAnomalyFromQueue(&flow); })
            || !matchesSom(receiver, flow))
            return fail("expected a flow anomaly after two captured packets");

        QFile file(ringFile);
        if (!file.open(QIODevice::ReadOnly))
            return fail("could not reread the mapped ring");
        for (int slot : {2, 3}) {
            NewPacketHeader frame{};
            if (!file.seek(slot * frameSize)
                || file.read(reinterpret_cast<char *>(&frame), sizeof(frame)) != sizeof(frame)
                || frame.flagReady != 0 || frame.size != sizeof(iphdr) + sizeof(tcphdr))
                return fail("receiver did not clear the consumed frame");
        }
        AnomalyNodeTCP extraTcp{};
        if (receiver.getTcpAnomalyFromQueue(&extraTcp) || receiver.getFlowAnomalyFromQueue(&flow))
            return fail("a consumed frame was delivered twice");
        return 0;
    }

    static int checkLoopback(PacksReceiver &receiver) {
        QUdpSocket listener, sender;
        if (!listener.bind(QHostAddress(QHostAddress::LocalHost), 0))
            return fail("could not bind UDP listener to loopback");
        const QByteArray datagram("kohmar-receiver-stand");
        AnomalyNodeFlow flow{};
        for (int attempt = 0; attempt < 20; ++attempt) {
            if (sender.writeDatagram(datagram, QHostAddress::LocalHost, listener.localPort())
                    != datagram.size()
                || !listener.waitForReadyRead(100))
                return fail("loopback datagram was not delivered");
            QByteArray received(datagram.size(), '\0');
            if (listener.readDatagram(received.data(), received.size()) != datagram.size()
                || received != datagram)
                return fail("unexpected loopback payload");
            if (waitFor([&] { return receiver.getFlowAnomalyFromQueue(&flow); }, 60)) {
                if (!matchesSom(receiver, flow))
                    return fail("flow anomaly does not match the winning neuron");
                AnomalyNodeTCP tcp{};
                if (receiver.getTcpAnomalyFromQueue(&tcp))
                    return fail("UDP traffic produced a TCP anomaly");
                return 0;
            }
        }
        return fail("no flow anomaly from loopback traffic captured by the kernel");
    }

    static bool matchesSom(PacksReceiver &receiver, const AnomalyNodeFlow &flow) {
        auto *som = receiver.getSOM();
        return flow.winner >= 0 && flow.winner < som->getN() * som->getM()
               && std::isfinite(flow.anomaly)
               && flow.anomaly == som->getNeuron(flow.winner / som->getM(),
                                                  flow.winner % som->getM())->getAnomaly();
    }
};
}

extern "C" {
int __real_open(const char *, int, ...);
void *__real_mmap(void *, size_t, int, int, int, off_t);
int __real_pthread_cond_wait(pthread_cond_t *, pthread_mutex_t *);

int __wrap_open(const char *path, int flags, ...) {
    if (std::strcmp(path, ringDevice) == 0) {
        // The writer must start after the consumer has entered its wait.
        if (!consumerWaiting.tryAcquire(1, 1500)) {
            errno = ETIMEDOUT;
            return -1;
        }
        if (device == Device::Missing) {
            mapping.store(Mapping::OpenFailed);
            errno = ENOENT;
            return -1;
        }
        if (device != Device::Kernel)
            path = ringFile;
        ringDescriptor = __real_open(path, device == Device::ReadOnly ? O_RDONLY : flags);
        if (ringDescriptor < 0)
            mapping.store(Mapping::OpenFailed);
        return ringDescriptor;
    }
    if (!(flags & O_CREAT))
        return __real_open(path, flags);
    va_list arguments;
    va_start(arguments, flags);
    const auto mode = va_arg(arguments, mode_t);
    va_end(arguments);
    return __real_open(path, flags, mode);
}

void *__wrap_mmap(void *address, size_t length, int protection, int flags, int fd, off_t offset) {
    auto *result = __real_mmap(address, length, protection, flags, fd, offset);
    if (fd == ringDescriptor)
        mapping.store(result == MAP_FAILED ? Mapping::MapFailed : Mapping::Ready);
    return result;
}

int __wrap_pthread_cond_wait(pthread_cond_t *condition, pthread_mutex_t *mutex) {
    consumerWaiting.release();
    return __real_pthread_cond_wait(condition, mutex);
}
}

int main(int argc, char **argv) {
    QApplication app(argc, argv);
    if (argc != 2)
        return 2;
    const QByteArray mode(argv[1]);
    if (mode == "live")
        device = Device::Kernel;
    else if (mode == "missing")
        device = Device::Missing;
    else if (mode == "read-only")
        device = Device::ReadOnly;
    else if (mode != "fixture")
        return 2;

    std::exit(ReceiverTest().run());
}
