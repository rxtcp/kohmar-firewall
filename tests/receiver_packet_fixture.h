#ifndef TESTS_RECEIVER_PACKET_FIXTURE_H
#define TESTS_RECEIVER_PACKET_FIXTURE_H

#include "Common/packsreceiver.h"

class PacksReceiverPacketFixture {
public:
    explicit PacksReceiverPacketFixture(PacksReceiver &receiver) : output(&receiver) {
        receiver.logger = &logger;
    }

    static const char *protocolLabel(PacksReceiver &receiver, int number) {
        return receiver.protocol_from_number(number);
    }

    void tcp(unsigned port, bool syn, bool ack, bool inbound = true) {
        struct {
            iphdr ip{};
            tcphdr tcp{};
        } packet;
        setIp(packet.ip, IPPROTO_TCP, inbound);
        packet.ip.tot_len = htons(sizeof(packet));
        packet.tcp.doff = 5;
        packet.tcp.source = htons(inbound ? port : 51000);
        packet.tcp.dest = htons(inbound ? 51000 : port);
        packet.tcp.syn = syn;
        packet.tcp.ack = ack;
        output.processing_packet(reinterpret_cast<const char *>(&packet), sizeof(packet));
    }

    void udp(const char *source = "10.0.0.8", const char *destination = "192.168.64.3") {
        struct {
            iphdr ip{};
            udphdr udp{};
        } packet;
        setIp(packet.ip, IPPROTO_UDP, true);
        packet.ip.saddr = inet_addr(source);
        packet.ip.daddr = inet_addr(destination);
        packet.ip.tot_len = htons(sizeof(packet));
        packet.udp.len = htons(sizeof(udphdr));
        packet.udp.source = htons(53);
        packet.udp.dest = htons(51000);
        output.processing_packet(reinterpret_cast<const char *>(&packet), sizeof(packet));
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
        output.processing_packet(reinterpret_cast<const char *>(&packet), sizeof(packet));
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

    NullLogger logger;
    PacksReceiver::OutputThread output;
};

#endif
