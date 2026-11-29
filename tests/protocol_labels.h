#ifndef TESTS_PROTOCOL_LABELS_H
#define TESTS_PROTOCOL_LABELS_H

#include <utility>

inline constexpr std::pair<int, const char *> protocolLabels[] = {
    {0, "tcp_dummy"}, {1, "icmp"}, {2, "igmp"}, {4, "ipip"},
    {6, "tcp"}, {8, "egp"}, {12, "pup"}, {17, "udp"}, {22, "idp"},
    {29, "tp"}, {41, "ipv6_header"}, {43, "ipv6_routing"}, {44, "ipv6_fragment"},
    {46, "vsvp"}, {47, "gre"}, {50, "esp"}, {51, "ah"}, {58, "icmpv6"},
    {59, "ipv6_none"}, {60, "ipv6_dstopts"}, {92, "mtp"}, {98, "encap"},
    {103, "pim"}, {108, "comp"}, {132, "sctp"}, {255, "raw"}, {-1, "unknown"},
};

#endif
