#include "receiver_files.h"
#include "receiver_packet_fixture.h"

#include <QCoreApplication>
#include <QCryptographicHash>

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <sys/resource.h>
#include <vector>

namespace {
using Clock = std::chrono::steady_clock;

double cpuSeconds(const rusage &usage) {
    return usage.ru_utime.tv_sec + usage.ru_stime.tv_sec +
           (usage.ru_utime.tv_usec + usage.ru_stime.tv_usec) / 1e6;
}
} // namespace

int main(int argc, char **argv) {
    QCoreApplication app(argc, argv);
    const auto arguments = app.arguments().mid(1);
    const bool formatLogs = arguments == QStringList{"--format-logs"};
    if (!arguments.isEmpty() && !formatLogs) {
        std::cerr << "Usage: capture_benchmark [--format-logs]\n";
        return 2;
    }
    constexpr auto flows = "9\n#window 20\n0 28 1 0 0 0 100 20 0 10\n85 84 1 100 0 0 0 0 0 1000\n";
    constexpr int groups = 100000;
    constexpr int packetsPerGroup = 20;

    TemporaryWorkingDirectory directory;
    std::srand(1729);
    if (!directory.enter() || !writeReceiverFiles(receiverSettings) || !writeFile("flow.samples", flows))
        return 1;

    PacketReceiver receiver;
    PacketReceiverFixture packets(receiver, formatLogs);
    QCryptographicHash scores(QCryptographicHash::Sha256);
    std::vector<std::chrono::nanoseconds> latency;
    latency.reserve(groups);
    rusage before{}, after{};
    if (getrusage(RUSAGE_SELF, &before) != 0)
        return 1;
    int tcpCount = 0;
    int flowCount = 0;
    const auto start = Clock::now();
    for (int group = 0; group < groups; ++group) {
        const auto windowStart = Clock::now();
        packets.tcp(80, true, false);
        packets.tcp(80, false, true, false);
        packets.tcp(80, false, true);
        packets.tcp(80, false, false, true, true);
        for (int index = 4; index < packetsPerGroup; ++index) {
            packets.udp();
            packets.advance(std::chrono::milliseconds(50));
        }
        TcpObservation tcp{};
        while (receiver.takeTcpObservation(&tcp)) {
            ++tcpCount;
            scores.addData(tcp.states + ',' + QByteArray::number(tcp.anomaly, 'g', 14) + '\n');
        }
        FlowObservation flow{};
        while (receiver.takeFlowObservation(&flow)) {
            ++flowCount;
            latency.push_back(Clock::now() - windowStart);
            scores.addData(QByteArray::number(flow.winner) + ',' + QByteArray::number(flow.anomaly, 'g', 14) +
                           '\n');
        }
    }
    const std::chrono::duration<double> elapsed = Clock::now() - start;
    if (getrusage(RUSAGE_SELF, &after) != 0 || latency.size() != groups || tcpCount != groups * 4)
        return 1;
    std::sort(latency.begin(), latency.end());
    const auto percentile = [&](std::size_t value) {
        return latency[(latency.size() * value - 1) / 100].count();
    };
    const auto trainingStart = Clock::now();
    receiver.reloadFlowModel();
    const auto trainingTime =
        std::chrono::duration_cast<std::chrono::microseconds>(Clock::now() - trainingStart);
    std::cout << "log_formatting=" << (formatLogs ? "on" : "off")
              << " packets_per_second=" << (groups * packetsPerGroup) / elapsed.count()
              << " cpu_seconds=" << cpuSeconds(after) - cpuSeconds(before) << " rss_kib=" << after.ru_maxrss
              << " window_p95_ns=" << percentile(95) << " window_p99_ns=" << percentile(99)
              << " training_us=" << trainingTime.count()
              << " capture_losses=" << receiver.droppedCaptureCount()
              << " score_losses=" << receiver.droppedAnomalyCount() << " tcp_scores=" << tcpCount
              << " flow_scores=" << flowCount << " score_order_sha256=" << scores.result().toHex().constData()
              << '\n';
}
