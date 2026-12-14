#include "Runtime/compose.h"
#include "Runtime/compose_adapters.h"
#include "Policy/adapters/netlink/netlinkmanager.h"
#include "Policy/domain/automatic_rule_set.h"
#include "Capture/packet_receiver.h"
#include "receiver_files.h"
#include "receiver_packet_fixture.h"
#include "receiver_ring_files.h"

#include <QCoreApplication>
#include <QElapsedTimer>
#include <QHostAddress>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QUdpSocket>

#include <array>
#include <atomic>
#include <cmath>
#include <cstdarg>
#include <cstring>
#include <iostream>
#include <poll.h>
#include <stdexcept>

namespace {
using receiver_fixture::frameSize;
using receiver_fixture::ringDevice;
using receiver_fixture::ringFile;
using receiver_fixture::ringSize;
using receiver_fixture::writeRing;

enum class Device {
    File,
    Overrun,
    QueuePressure,
    Incompatible,
    Missing,
    Recovery,
    ReadOnly,
    Kernel,
    KernelProbe,
    Idle,
    Application,
    ApplicationIdle,
    ScorerFailure,
    ScorerReadsSettings
};
enum class Mapping { Pending, OpenFailed, MapFailed, Ready };

Device device = Device::File;
std::atomic<Mapping> mapping{Mapping::Pending};
int ringDescriptor = -1;
int discardNetlinkReplies = 0;

class ReceiverTest {
public:
    int run() {
        TemporaryWorkingDirectory directory;
        if (!directory.enter() || !writeReceiverFiles(receiverSettings)
            || !writeFile("readerd.conf", "max_buffer_memory=8192\n"
                                         "sniffer_memory_map_size=8192\n"
                                         "buffer_delay=5\nlogging=off\n"))
            return fail("could not create receiver files");
        if ((device == Device::Idle || device == Device::ApplicationIdle) &&
            (!writeEmptyRing(ADS_RING_VERSION) ||
             !writeFile("readerd.conf", "max_buffer_memory=8192\n"
                                       "sniffer_memory_map_size=8192\n"
                                       "buffer_delay=60000\nlogging=off\n")))
            return fail("could not create idle ring");
        if ((device == Device::File || device == Device::ReadOnly || device == Device::Application ||
             device == Device::ScorerFailure || device == Device::ScorerReadsSettings) &&
            !writeRing())
            return fail("could not create ring file");
        if ((device == Device::Overrun || device == Device::QueuePressure) && !writeRing(true))
            return fail("could not create a ring containing four publications");
        if (device == Device::QueuePressure &&
            !writeFile("readerd.conf", "max_buffer_memory=2150\nbuffer_delay=5\nlogging=off\n"))
            return fail("could not configure a one-packet buffer");
        if (device == Device::Incompatible && !writeEmptyRing(0))
            return fail("could not create a legacy ring");

        if (device == Device::KernelProbe) {
            if (!writeFile("readerd.conf", "max_buffer_memory=131072\nbuffer_delay=20\nlogging=off\n"))
                return fail("could not configure the application capture probe");
            PacketReceiver receiver;
            return probeApplication(receiver);
        }
        if (device == Device::Kernel) {
            if (!checkLiveRules())
                return fail("ADS could not reconcile a rule with the running module");
            if (!clearLiveRing())
                return fail("could not clear previously captured frames");
        }

        std::srand(1729);
        DetectorScorers scorers;
        PacketReceiver *activeReceiver = nullptr;
        bool modelReloaded = false;
        if (device == Device::ScorerReadsSettings) {
            scorers.flow = [&](const FlowFeatures &) {
                const auto before = activeReceiver->currentFlowModelVersion();
                const auto after = activeReceiver->reloadFlowModel();
                modelReloaded = after.error.isEmpty() && after.version != before;
                return FlowScore{20., 0};
            };
            const auto score = [&](const TcpSequence &) {
                return DetectorOutput{double(activeReceiver->flowWindowPacketLimit())};
            };
            const auto feedback = [&](const QByteArray &) -> std::optional<QString> {
                if (activeReceiver->flowWindowPacketLimit() == 2)
                    return std::nullopt;
                return QStringLiteral("wrong limit");
            };
            if (!scorers.registerDetector(
                    {DetectorId{71}, DetectorScorers::ExtensionTcp{score}, {}, feedback}))
                return fail("could not register the detector that reads settings");
        }
        if (device == Device::Application &&
            !scorers.registerDetector(
                {DetectorId{71}, DetectorScorers::ExtensionTcp{[](const TcpSequence &input) {
                     return DetectorOutput{double(input.history.size())};
                 }}}))
            return fail("could not register the application fixture detector");
        if (device == Device::ScorerFailure &&
            !scorers.registerDetector(
                {DetectorId{71},
                 DetectorScorers::ExtensionTcp{[](const TcpSequence &) -> std::optional<DetectorOutput> {
                     throw std::runtime_error("test scorer failed");
                 }}}))
            return fail("could not register the throwing detector");
        PacketReceiver receiver(std::move(scorers));
        activeReceiver = &receiver;
        receiver.setFlowWindowPacketLimit(2);
        if (device == Device::Application || device == Device::ApplicationIdle)
            return checkApplication(receiver);
        std::unique_lock<std::mutex> paused;
        if (device == Device::QueuePressure)
            paused = PacketReceiverFixture::holdProcessing(receiver);
        receiver.start();
        receiver.wait();
        if (!waitFor([&] { return mapping.load() != Mapping::Pending; }))
            return fail("the receiver did not try to map the device");

        if (device == Device::Missing)
            return checkUnavailable(receiver, Mapping::OpenFailed);
        if (device == Device::Recovery) {
            if (!waitFor([&] { return !receiver.captureError().isEmpty(); }) || !writeRing())
                return fail("the capture device must report its initial absence");
            if (!waitFor([&] { return mapping.load() == Mapping::Ready && receiver.captureError().isEmpty(); }))
                return fail("the receiver did not reopen the capture device when it became available");
            return checkPackets(receiver);
        }
        if (device == Device::ReadOnly)
            return checkUnavailable(receiver, Mapping::MapFailed);
        if (mapping.load() != Mapping::Ready)
            return fail("ring mapping failed");
        if (device == Device::Idle) {
            receiver.stop();
            if (!receiver.captureError().isEmpty())
                return fail("an idle ring with the current version must remain usable");
            return checkUnavailable(receiver, Mapping::Ready);
        }
        if (device == Device::Incompatible)
            return waitFor([&] { return receiver.captureError().contains("Incompatible"); })
                ? 0 : fail("a legacy kernel ring must cause a capture error");
        if (device == Device::ScorerFailure) {
            const auto diagnosed =
                waitFor([&] { return receiver.captureError().contains("test scorer failed"); });
            receiver.stop();
            return diagnosed ? 0 : fail("the capture worker did not report the exception");
        }
        if (device == Device::ScorerReadsSettings) {
            std::optional<DetectorScore> score;
            if (!waitFor([&] { return bool(score = receiver.takeDetectorScore()); }) ||
                score->output.score != 2. || receiver.saveDetectorFeedback(DetectorId{71}, {}))
                return fail("scoring and feedback must be able to read receiver settings");
            if (!waitFor([&] { return bool(receiver.takeDetectorScore()); }))
                return fail("the second TCP observation was not scored");
            receiver.stop();
            FlowObservation flow{};
            if (!modelReloaded || assignObservation(receiver.takeFlowObservation(), flow))
                return fail("a SOM score completed after its model was replaced");
            return 0;
        }
        if (device == Device::Overrun)
            return checkOverrun(receiver);
        if (device == Device::QueuePressure) {
            const bool lost = waitFor([&] { return receiver.droppedCaptureCount() >= 2; });
            paused.unlock();
            const auto stats = receiver.captureStatistics();
            return lost && stats.ringSlotsSkipped == 1 && stats.captureQueueLosses > 0 &&
                           stats.kernelCaptureLosses == 0
                       ? 0
                       : fail("capture statistics must distinguish ring overruns and queue drops");
        }
        return device == Device::Kernel ? checkLoopback(receiver) : checkPackets(receiver);
    }

private:
  static int probeApplication(PacketReceiver &receiver) {
      auto application = bindAdsApplication(receiver, nullptr);
      quint64 scores = 0;
      QJsonArray observations;
      QObject::connect(
          application.get(), &AdsApplication::detectorScore, application.get(),
          [&](const DetectorScore &score) {
              ++scores;
              if (const auto *flow = std::get_if<FlowObservation>(&score.detail)) {
                  const auto now = std::chrono::steady_clock::now().time_since_epoch();
                  observations.append(QJsonObject{
                      {"at_ns",
                       QString::number(std::chrono::duration_cast<std::chrono::nanoseconds>(now).count())},
                      {"packets", flow->packetCount},
                      {"source", QHostAddress(ntohl(flow->target.source)).toString()},
                      {"destination", QHostAddress(ntohl(flow->target.destination)).toString()},
                      {"protocol", std::to_underlying(flow->target.protocol)},
                  });
              }
          });
      application->startCapture();
      application->startMonitoring();
      for (;;) {
          QCoreApplication::processEvents();
          pollfd input{STDIN_FILENO, POLLIN, 0};
          if (poll(&input, 1, 2) <= 0)
              continue;
          std::string command;
          if (!std::getline(std::cin, command) || command == "stop") {
              application->stop();
              return 0;
          }
          if (command != "snapshot")
              return fail("unknown capture probe command");
          const auto stats = application->captureStatistics();
          const QJsonObject snapshot{
              {"active", stats.captureActive},
              {"captured", qint64(stats.capturedPackets)},
              {"processed", qint64(stats.processedPackets)},
              {"kernel_losses", qint64(stats.kernelCaptureLosses)},
              {"ring_skips", qint64(stats.ringSlotsSkipped)},
              {"capture_queue_losses", qint64(stats.captureQueueLosses)},
              {"score_queue_losses", qint64(stats.scoreQueueLosses)},
              {"tcp_untracked_openings", qint64(stats.tcpOpeningsWithoutTracking)},
              {"capture_queue_depth", qint64(stats.captureQueueDepth)},
              {"score_queue_depth", qint64(stats.scoreQueueDepth)},
              {"scores", qint64(scores)},
              {"window_packets", receiver.flowWindowPacketLimit()},
              {"observations", std::exchange(observations, {})},
          };
          std::cout << QJsonDocument(snapshot).toJson(QJsonDocument::Compact).constData() << std::endl;
      }
  }

  static int checkApplication(PacketReceiver &receiver) {
      QList<double> first, second, extra;
      const auto runtime = bindAdsApplication(receiver, nullptr);
      auto &application = *runtime;
      const auto subscribe = [&](QList<double> &results) {
          QObject::connect(&application, &AdsApplication::detectorScore, &application,
                           [&results](const DetectorScore &score) {
                               if (score.detector == DetectorId::Pst)
                                   results.append(score.output.score);
                           });
      };
      subscribe(first);
      subscribe(second);
      QObject::connect(&application, &AdsApplication::detectorScore, &application,
                       [&](const DetectorScore &score) {
                           if (score.detector == DetectorId{71})
                               extra.append(score.output.score);
                       });
      application.startCapture();
      receiver.wait();
      application.startMonitoring();
      if (!waitFor([&] { return mapping.load() == Mapping::Ready; }))
          return fail("application failed to open the fixture device");
      if (device == Device::Application && !waitFor([&] {
              QCoreApplication::processEvents();
              return first.size() >= 2 && extra.size() >= 2;
          }))
          return fail("application did not deliver the fixture scores");

      const auto count = first.size();
      application.stop();
      application.pollTcp();
      QCoreApplication::processEvents();
      if (first != second || first.size() != count)
          return fail("observers diverged or received scores after shutdown");
      if (device == Device::ApplicationIdle)
          return first.isEmpty() && receiver.captureError().isEmpty()
                     ? 0
                     : fail("unexpected idle capture result");
      if (first.size() != 2 || std::abs(first.first() - 7.5932750813616812) > 1e-10 ||
          std::abs(first.last() - 3.8309464179295505) > 1e-10 || extra != QList<double>{1., 2.})
          return fail("application scores differ from the packet fixture baseline");
      return 0;
  }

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

    static bool writeEmptyRing(unsigned version) {
        QByteArray bytes(ringSize, '\0');
        const AdsRingControl control{0, version, {0, 0}};
        std::memcpy(bytes.data(), &control, sizeof(control));
        return writeFile(ringFile, bytes);
    }

    static int checkOverrun(PacketReceiver &receiver) {
        const std::array<int, 3> ports{80, 51000, 51001};
        const std::array<QByteArray, 3> states{"1", "12", "1"};
        TcpObservation tcp{};
        for (size_t i = 0; i < ports.size(); ++i)
            if (!waitFor([&] { return assignObservation(receiver.takeTcpObservation(), tcp); }) ||
                tcp.source.port != ports[i] || tcp.states != states[i])
                return fail("surviving frames must be delivered in publication order after an overrun");
        if (assignObservation(receiver.takeTcpObservation(), tcp))
            return fail("a surviving frame was delivered twice");
        return 0;
    }

    static bool clearLiveRing() {
        QFile file(ringDevice);
        if (!file.open(QIODevice::ReadWrite))
            return false;
        const auto size = PacketRingReader::mappingSize(file.handle());
        if (!size)
            return false;
        auto *bytes = file.map(0, size);
        if (!bytes)
            return false;
        const int consumed = 0;
        for (size_t offset = frameSize; offset < size; offset += frameSize)
            std::memcpy(bytes + offset, &consumed, sizeof(consumed));
        return file.unmap(bytes);
    }

    static bool checkLiveRules() {
        NetLinkManager link;
        using policy::PublicationResult;
        const policy::AutomaticRule rule{{-42},
                                         {policy::Direction::Input, 0, std::nullopt, std::nullopt, 53001,
                                          policy::Protocol::Udp, policy::Verdict::Accept}};
        const auto readPort = [&link, &rule](std::optional<std::uint16_t> expected) {
            const auto rules = link.readAutomaticPolicy();
            if (!rules)
                return false;
            std::optional<std::uint16_t> port;
            for (const auto &listed : *rules)
                if (listed.id.value == rule.id.value && listed.match.source == 0 && !listed.match.destination)
                    port = listed.match.destinationPort;
            return port == expected;
        };
        if (!readPort(std::nullopt))
            return false;
        discardNetlinkReplies = 2;
        const bool added =
            link.addAutomaticRule(rule) == PublicationResult::Applied && discardNetlinkReplies == 0;
        discardNetlinkReplies = 0;
        auto other = rule;
        other.match.destinationPort = 53002;
        const bool matched = added && link.removeAutomaticRule(other) == PublicationResult::Applied &&
                             readPort(rule.match.destinationPort);
        const bool removed = link.removeAutomaticRule(rule) == PublicationResult::Applied;
        return matched && removed && readPort(std::nullopt);
    }

    static int checkUnavailable(PacketReceiver &receiver, Mapping expected) {
        TcpObservation tcp{};
        FlowObservation flow{};
        if (expected != Mapping::Ready &&
            !waitFor([&] { return receiver.captureError().contains("ads_sniff_mmap"); }))
            return fail("open/mmap failure must identify the capture device");
        if (mapping.load() != expected || assignObservation(receiver.takeTcpObservation(), tcp) ||
            assignObservation(receiver.takeFlowObservation(), flow))
            return fail("an unavailable ring must produce no anomalies");
        return 0;
    }

    static int checkPackets(PacketReceiver &receiver) {
        // The training fixture alternates '1' and '2'; gamma is 0.0001 over 256 symbols.
        const double firstScore = -std::log(0.4969);
        const std::array<double, 2> expected{firstScore, firstScore - std::log(0.9937)};
        const std::array<QByteArray, 2> sequences{"1", "12"};
        for (size_t i = 0; i < expected.size(); ++i) {
            TcpObservation tcp{};
            if (!waitFor([&] { return assignObservation(receiver.takeTcpObservation(), tcp); }))
                return fail("missing TCP anomaly from mapped frame");
            if (tcp.source.address != inet_addr(i == 0 ? "10.0.0.8" : "192.168.64.3") ||
                tcp.destination.address != inet_addr(i == 0 ? "192.168.64.3" : "10.0.0.8") ||
                tcp.source.port != (i == 0 ? 80 : 51000) || tcp.destination.port != (i == 0 ? 51000 : 80) ||
                std::abs(tcp.anomaly - expected[i] * 100. / (-(i + 1.) * std::log(.0001))) > 1e-10 ||
                tcp.states != sequences[i] || tcp.predictor != detection::TcpPredictor::Http)
                return fail("unexpected TCP tuple, state string or score");
        }

        FlowObservation flow{};
        if (!waitFor([&] { return assignObservation(receiver.takeFlowObservation(), flow); }) ||
            !matchesSom(receiver, flow))
            return fail("expected a flow anomaly after two captured packets");

        QFile file(ringFile);
        if (!file.open(QIODevice::ReadOnly | QIODevice::Unbuffered))
            return fail("could not reread the mapped ring");
        for (int slot : {2, 3}) {
            // The packet worker can publish its score before the reader releases the slot.
            if (!waitFor([&] {
                    NewPacketHeader frame{};
                    return file.seek(slot * frameSize) &&
                           file.read(reinterpret_cast<char *>(&frame), sizeof(frame)) == sizeof(frame) &&
                           frame.flagReady == 0 && frame.size == sizeof(iphdr) + sizeof(tcphdr);
                }))
                return fail("receiver did not clear the consumed frame");
        }
        TcpObservation extraTcp{};
        if (assignObservation(receiver.takeTcpObservation(), extraTcp) ||
            assignObservation(receiver.takeFlowObservation(), flow))
            return fail("a consumed frame was delivered twice");
        return checkLatePacket(receiver);
    }

    static int checkLatePacket(PacketReceiver &receiver) {
        QFile producer(ringFile);
        if (!producer.open(QIODevice::ReadWrite))
            return fail("could not open the ring as a producer");
        auto *ring = producer.map(0, ringSize);
        if (!ring)
            return fail("could not map the producer ring");

        // Publish a valid IPv4 packet with an option word after the queue drains.
        iphdr ip{};
        ip.version = 4;
        ip.ihl = 6;
        ip.protocol = IPPROTO_TCP;
        ip.tot_len = htons(24 + sizeof(tcphdr));
        ip.saddr = inet_addr("10.0.0.8");
        ip.daddr = inet_addr("192.168.64.3");
        tcphdr tcp{};
        tcp.source = htons(22);
        tcp.dest = htons(51001);
        tcp.doff = 5;
        tcp.syn = 1;

        auto *frame = reinterpret_cast<NewPacketHeader *>(ring + frameSize);
        auto *payload = reinterpret_cast<char *>(frame + 1);
        std::memcpy(payload, &ip, sizeof(ip));
        std::memset(payload + sizeof(ip), 0, 4);
        std::memcpy(payload + 24, &tcp, sizeof(tcp));
        frame->size = ntohs(ip.tot_len);
        const __u64 sequence = 4;
        std::memcpy(ring + frameSize + ADS_FRAME_SEQUENCE_OFFSET, &sequence, sizeof(sequence));
        __atomic_store_n(&frame->flagReady, 1, __ATOMIC_RELEASE);
        auto *control = reinterpret_cast<AdsRingControl *>(ring);
        __atomic_store_n(&control->head, 1, __ATOMIC_RELAXED);
        __atomic_store_n(&control->publication, 1, __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_RELEASE);
        __atomic_store_n(&control->sequence.low, unsigned(sequence), __ATOMIC_RELAXED);
        __atomic_store_n(&control->publication, 2, __ATOMIC_RELEASE);
        producer.unmap(ring);

        TcpObservation next{};
        if (!waitFor([&] { return assignObservation(receiver.takeTcpObservation(), next); }))
            return fail("the consumer did not wake for a packet published after idle");
        if (next.source.port != 22 || next.destination.port != 51001 ||
            next.predictor != detection::TcpPredictor::Ssh || next.states != "1")
            return fail("IPv4 options changed the TCP tuple or state");
        FlowObservation idleWindow{};
        if (!waitFor([&] { return assignObservation(receiver.takeFlowObservation(), idleWindow); }, 5000) ||
            idleWindow.packetCount != 1 || idleWindow.packetsPerSecond != 0.5)
            return fail("one packet must close its flow window after capture goes idle");
        return 0;
    }

    static int checkLoopback(PacketReceiver &receiver) {
        QUdpSocket listener, sender;
        if (!listener.bind(QHostAddress(QHostAddress::LocalHost), 0))
            return fail("could not bind UDP listener to loopback");
        const QByteArray datagram("kohmar-receiver-stand");
        FlowObservation flow{};
        for (int attempt = 0; attempt < 20; ++attempt) {
            if (sender.writeDatagram(datagram, QHostAddress::LocalHost, listener.localPort())
                    != datagram.size()
                || !listener.waitForReadyRead(100))
                return fail("loopback datagram was not delivered");
            QByteArray received(datagram.size(), '\0');
            if (listener.readDatagram(received.data(), received.size()) != datagram.size()
                || received != datagram)
                return fail("unexpected loopback payload");
            if (waitFor([&] { return assignObservation(receiver.takeFlowObservation(), flow); }, 60)) {
                if (!matchesSom(receiver, flow))
                    return fail("flow anomaly is outside the expected score range");
                TcpObservation tcp{};
                if (assignObservation(receiver.takeTcpObservation(), tcp))
                    return fail("UDP traffic produced a TCP anomaly");
                return 0;
            }
        }
        return fail("no flow anomaly from loopback traffic captured by the kernel");
    }

    static bool matchesSom(PacketReceiver &receiver, const FlowObservation &flow) {
        const auto som = receiver.flowModel();
        return flow.winner >= 0 && flow.winner < som->getN() * som->getM() && std::isfinite(flow.anomaly) &&
               flow.anomaly >=
                   som->cell(flow.winner / som->getM(), flow.winner % som->getM())->getAnomaly() &&
               flow.anomaly <= 100.;
    }
};
}

extern "C" {
int __real_open(const char *, int, ...);
void *__real_mmap(void *, size_t, int, int, int, off_t);
ssize_t __real_recvmsg(int, msghdr *, int);

ssize_t __wrap_recvmsg(int fd, msghdr *message, int flags) {
    const auto bytes = __real_recvmsg(fd, message, flags);
    if (bytes >= 0 && discardNetlinkReplies > 0) {
        --discardNetlinkReplies;
        errno = EAGAIN;
        return -1;
    }
    return bytes;
}

int __wrap_open(const char *path, int flags, ...) {
    if (std::strcmp(path, ringDevice) == 0) {
        if (device == Device::Missing) {
            mapping.store(Mapping::OpenFailed);
            errno = ENOENT;
            return -1;
        }
        if (device != Device::Kernel && device != Device::KernelProbe)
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


}

int main(int argc, char **argv) {
    QCoreApplication app(argc, argv);
    if (argc != 2)
        return 2;
    const QByteArray mode(argv[1]);
    if (mode == "live")
        device = Device::Kernel;
    else if (mode == "probe")
        device = Device::KernelProbe;
    else if (mode == "missing")
        device = Device::Missing;
    else if (mode == "recovery")
        device = Device::Recovery;
    else if (mode == "read-only")
        device = Device::ReadOnly;
    else if (mode == "stop-idle")
        device = Device::Idle;
    else if (mode == "overrun")
        device = Device::Overrun;
    else if (mode == "queue-pressure")
        device = Device::QueuePressure;
    else if (mode == "scorer-failure")
        device = Device::ScorerFailure;
    else if (mode == "scorer-reads-settings")
        device = Device::ScorerReadsSettings;
    else if (mode == "incompatible")
        device = Device::Incompatible;
    else if (mode == "application")
        device = Device::Application;
    else if (mode == "application-idle")
        device = Device::ApplicationIdle;
    else if (mode != "fixture")
        return 2;

    return ReceiverTest().run();
}
