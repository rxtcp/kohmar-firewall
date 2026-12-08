#ifndef TESTS_RECEIVER_PACKET_FIXTURE_H
#define TESTS_RECEIVER_PACKET_FIXTURE_H

#include "Capture/packet_receiver_impl.h"
#include "tests/support/NullLogger.h"
#include <cstring>

class PacketReceiverFixture {
  public:
    explicit PacketReceiverFixture(PacketReceiver &receiver, bool formatLogs = true)
        : output(*receiver.impl) {
        receiver.impl->logger = formatLogs ? &logger : nullptr;
    }

    ~PacketReceiverFixture() {
        std::lock_guard<std::mutex> lock(output.receiver->capture.mutex);
        if (output.receiver->capture.ring == &publication)
            output.receiver->capture.ring = nullptr;
        if (output.receiver->logger == &logger)
            output.receiver->logger = nullptr;
    }

    void publishUpTo(__u64 sequence) {
        std::lock_guard<std::mutex> lock(output.receiver->capture.mutex);
        ringMemory.control.sequence = {__u32(sequence), __u32(sequence >> 32)};
        output.receiver->capture.ring = &publication;
    }

    void pollAtIdleDeadline() {
        const auto event = output.receiver->capture.next(now);
        if (const auto *idle = std::get_if<CaptureTransport::Idle>(&event))
            output.processIdle(idle->publication);
    }

    static const char *protocolLabel(PacketReceiver &receiver, int number) {
        return receiver.impl->protocol_from_number(number);
    }

    static std::unique_lock<std::mutex> holdProcessing(PacketReceiver &receiver) {
        return std::unique_lock<std::mutex>(receiver.impl->processingMutex);
    }

    void tcp(unsigned port, bool syn, bool ack, bool inbound = true, bool reset = false, bool fin = false,
             unsigned sequence = 0, const char *remote = "10.0.0.8",
             const char *local = "192.168.64.3", __u64 capturedSequence = 0,
             unsigned acknowledgement = 0, __u64 droppedBefore = 0, unsigned localPort = 51000,
             unsigned payloadBytes = 0) {
        struct {
            iphdr ip{};
            tcphdr tcp{};
        } packet;
        setIp(packet.ip, IPPROTO_TCP, inbound);
        packet.ip.saddr = inet_addr(inbound ? remote : local);
        packet.ip.daddr = inet_addr(inbound ? local : remote);
        packet.ip.tot_len = htons(sizeof(packet) + payloadBytes);
        packet.tcp.doff = 5;
        packet.tcp.source = htons(inbound ? port : localPort);
        packet.tcp.dest = htons(inbound ? localPort : port);
        packet.tcp.syn = syn;
        packet.tcp.ack = ack;
        packet.tcp.rst = reset;
        packet.tcp.fin = fin;
        packet.tcp.seq = htonl(sequence);
        packet.tcp.ack_seq = htonl(acknowledgement);
        QByteArray bytes(reinterpret_cast<const char *>(&packet), sizeof(packet));
        bytes.append(QByteArray(payloadBytes, '\0'));
        output.processPacket({bytes.constData(), static_cast<std::size_t>(bytes.size())},
                             {unsigned(bytes.size()), inbound ? 1u : 2u, 0, droppedBefore}, now,
                             capturedSequence);
    }

    void udp(const char *source = "10.0.0.8", const char *destination = "192.168.64.3",
             __u64 capturedSequence = 0, unsigned udpLength = sizeof(udphdr)) {
        struct {
            iphdr ip{};
            udphdr udp{};
        } packet;
        setIp(packet.ip, IPPROTO_UDP, true);
        packet.ip.saddr = inet_addr(source);
        packet.ip.daddr = inet_addr(destination);
        packet.ip.tot_len = htons(sizeof(packet));
        packet.udp.len = htons(udpLength);
        packet.udp.source = htons(53);
        packet.udp.dest = htons(51000);
        output.processPacket({reinterpret_cast<const char *>(&packet), sizeof(packet)}, {sizeof(packet), 1},
                             now, capturedSequence);
    }

    void largeTcpAggregate(unsigned length) {
        QByteArray bytes(ADS_CAPTURE_BYTES, '\0');
        iphdr ip{};
        setIp(ip, IPPROTO_TCP, true);
        tcphdr tcp{};
        tcp.source = htons(80);
        tcp.dest = htons(51000);
        tcp.doff = 5;
        tcp.ack = 1;
        std::memcpy(bytes.data(), &ip, sizeof(ip));
        std::memcpy(bytes.data() + sizeof(ip), &tcp, sizeof(tcp));
        output.processPacket({bytes.constData(), static_cast<std::size_t>(bytes.size())}, {length, 1}, now);
    }

    void ipOnly(int protocol, const char *source = "10.0.0.8",
                const char *destination = "192.168.64.3") {
        iphdr packet{};
        packet.version = 4;
        packet.ihl = 5;
        packet.tot_len = htons(sizeof(packet));
        packet.protocol = protocol;
        packet.saddr = inet_addr(source);
        packet.daddr = inet_addr(destination);
        output.processPacket({reinterpret_cast<const char *>(&packet), sizeof(packet)}, {sizeof(packet), 1},
                             now);
    }

    void observeRecord(const QByteArray &bytes, AdsCaptureInfo info) {
        output.processPacket({bytes.constData(), static_cast<std::size_t>(bytes.size())}, info, now);
    }

    void icmpEcho() {
        struct { iphdr ip{}; unsigned char echo[64]{}; } packet;
        setIp(packet.ip, IPPROTO_ICMP, true);
        packet.ip.tot_len = htons(sizeof(packet));
        packet.echo[0] = 8; // echo request
        output.processPacket({reinterpret_cast<const char *>(&packet), sizeof(packet)}, {sizeof(packet), 1},
                             now);
    }

    void advance(std::chrono::steady_clock::duration interval) { now += interval; }

    void datagram(int wireLength, const char *source = "10.0.0.8",
                  unsigned direction = 1, unsigned padding = 0) {
        QByteArray bytes(std::min(2000, wireLength), '\0');
        iphdr ip{};
        setIp(ip, IPPROTO_UDP, true);
        ip.saddr = inet_addr(source);
        ip.tot_len = htons(wireLength);
        udphdr udp{};
        udp.source = htons(53);
        udp.dest = htons(51000);
        udp.len = htons(wireLength - sizeof(ip) - padding);
        std::memcpy(bytes.data(), &ip, sizeof(ip));
        std::memcpy(bytes.data() + sizeof(ip), &udp, sizeof(udp));
        output.processPacket({bytes.constData(), static_cast<std::size_t>(bytes.size())},
                             {unsigned(wireLength), direction}, now);
    }

private:
    static void setIp(iphdr &header, int protocol, bool inbound) {
        const auto local = inet_addr("192.168.64.3");
        const auto remote = inet_addr("10.0.0.8");
        header.version = 4;
        header.ihl = 5;
        header.protocol = protocol;
        header.saddr = inbound ? remote : local;
        header.daddr = inbound ? local : remote;
    }

    std::chrono::steady_clock::time_point now{};
    NullLogger logger;
    PacketReceiver::Impl::PacketProcessor output;
    struct {
        AdsRingControl control{};
        std::array<char, 2 * ADS_FRAME_BYTES - sizeof(AdsRingControl)> frames{};
    } ringMemory;
    PacketRingReader publication{{reinterpret_cast<char *>(&ringMemory), sizeof(ringMemory)}};
};

#endif
