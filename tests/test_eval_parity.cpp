#include "Runtime/capture_evaluation.h"
#include "receiver_files.h"
#include "receiver_packet_fixture.h"

#include <QCoreApplication>
#include <QtEndian>
#include <iostream>

namespace {
void append32(QByteArray &bytes, quint32 value) {
    const auto little = qToLittleEndian(value);
    bytes.append(reinterpret_cast<const char *>(&little), sizeof(little));
}

void record(QByteArray &pcap, const QByteArray &frame, quint32 seconds, quint32 nanos) {
    for (const auto value : {seconds, nanos, quint32(frame.size()), quint32(frame.size())})
        append32(pcap, value);
    pcap.append(frame);
}
} // namespace

int main(int argc, char **argv) {
    QCoreApplication app(argc, argv);
    TemporaryWorkingDirectory directory;
    if (!directory.enter() || !writeReceiverFiles(receiverSettings))
        return 1;

    PacketReceiver live;
    PacketReceiverFixture fixture(live, false);
    QByteArray pcap;
    for (const quint32 word : {0xa1b23c4du, 0x00040002u, 0u, 0u, 65535u, 101u})
        append32(pcap, word);

    iphdr ip{};
    ip.ihl = 5;
    ip.version = 4;
    ip.saddr = inet_addr("10.0.0.8");
    ip.daddr = inet_addr("192.168.64.3");
    ip.protocol = IPPROTO_TCP;
    ip.tot_len = htons(sizeof(ip) + sizeof(tcphdr));
    tcphdr tcp{};
    tcp.doff = 5;
    tcp.source = htons(80);
    tcp.dest = htons(51000);
    tcp.syn = 1;
    QByteArray frame(reinterpret_cast<const char *>(&ip), sizeof(ip));
    frame.append(reinterpret_cast<const char *>(&tcp), sizeof(tcp));
    record(pcap, frame, 100, 19);
    fixture.observeRecord(frame, {unsigned(frame.size()), 1});
    auto first = live.takeTcpObservation();
    if (!first)
        return 1;

    ip.protocol = IPPROTO_UDP;
    ip.tot_len = htons(sizeof(ip) + sizeof(udphdr));
    udphdr udp{};
    udp.source = htons(53);
    udp.dest = htons(51000);
    udp.len = htons(sizeof(udp));
    frame = QByteArray(reinterpret_cast<const char *>(&ip), sizeof(ip));
    frame.append(reinterpret_cast<const char *>(&udp), sizeof(udp));
    fixture.advance(std::chrono::seconds(2));
    record(pcap, frame, 102, 19);
    fixture.observeRecord(frame, {unsigned(frame.size()), 1});
    auto timeout = live.takeFlowObservation();
    if (!timeout)
        return 1;
    fixture.advance(std::chrono::seconds(2));
    fixture.pollAtIdleDeadline();
    auto last = live.takeFlowObservation();
    if (!last || !writeFile("parity.pcap", pcap))
        return 1;

    std::vector<std::pair<DetectorId, double>> observations;
    evaluation::Run output;
    evaluation::Output callbacks;
    callbacks.score = [&](const DetectorScore &score, const evaluation::ScorePosition &, std::uint64_t,
                          std::uint64_t, bool) -> evaluation::OutputResult {
        observations.emplace_back(score.detector, score.output.score);
        return {};
    };
    const auto result = evaluation::run({"parity.pcap", ".", "parity"}, callbacks, output);
    if (!result) {
        std::cerr << result.error().detail.toStdString() << '\n';
        return 1;
    }
    const std::vector expected{std::pair{DetectorId::Pst, first->anomaly},
                               std::pair{DetectorId::Som, timeout->anomaly},
                               std::pair{DetectorId::Som, last->anomaly}};
    if (observations != expected || output.counts.accepted != 2) {
        std::cerr << "File replay differs from the shared processor fixture\n";
        return 1;
    }
}
