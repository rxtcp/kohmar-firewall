#ifndef TESTS_RECEIVER_RING_FILES_H
#define TESTS_RECEIVER_RING_FILES_H

#include "receiver_files.h"
#include "Capture/packet_ring.h"

#include <arpa/inet.h>
#include <cstring>
#include <linux/ip.h>
#include <linux/tcp.h>

namespace receiver_fixture {
inline constexpr int ringSize = 8192;
inline constexpr int frameSize = 2048;
inline constexpr char ringDevice[] = "/dev/ads_sniff_mmap";
inline constexpr char ringFile[] = "ring.fixture";

inline bool writeRing(bool overrun = false, unsigned direction = 0) {
    QByteArray bytes(ringSize, '\0');
    const AdsRingControl control{overrun ? 1u : 3u, ADS_RING_VERSION, {overrun ? 4u : 3u, 0}};
    std::memcpy(bytes.data(), &control, sizeof(control));
    for (int slot = overrun ? 1 : 2; slot <= 3; ++slot) {
        iphdr ip{};
        ip.version = 4;
        ip.ihl = 5;
        ip.protocol = IPPROTO_TCP;
        ip.tot_len = htons(sizeof(iphdr) + sizeof(tcphdr));
        ip.saddr = inet_addr(slot == 2 ? "10.0.0.8" : "192.168.64.3");
        ip.daddr = inet_addr(slot == 2 ? "192.168.64.3" : "10.0.0.8");
        tcphdr tcp{};
        tcp.source = htons(slot == 1 ? 51001 : slot == 2 ? 80 : 51000);
        tcp.dest = htons(slot == 1 ? 22 : slot == 2 ? 51000 : 80);
        tcp.doff = 5;
        tcp.syn = slot != 3;
        tcp.ack = slot == 3;

        auto *frame = bytes.data() + slot * frameSize;
        const NewPacketHeader header{1, int(sizeof(ip) + sizeof(tcp))};
        std::memcpy(frame, &header, sizeof(header));
        std::memcpy(frame + sizeof(header), &ip, sizeof(ip));
        std::memcpy(frame + sizeof(header) + sizeof(ip), &tcp, sizeof(tcp));
        const __u64 sequence = slot == 1 ? 4 : slot;
        std::memcpy(frame + ADS_FRAME_SEQUENCE_OFFSET, &sequence, sizeof(sequence));
        const AdsCaptureInfo info{0, direction, 0, 0};
        std::memcpy(frame + frameSize - sizeof(info), &info, sizeof(info));
    }
    return writeFile(ringFile, bytes);
}
} // namespace receiver_fixture

#endif
