/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef STRUCTS_H
#define STRUCTS_H

#include <linux/types.h>

#define DELETE_RULE_COMMAND 0
#define ADD_RULE_COMMAND 1
#define UPDATE_RULE_COMMAND 2
#define GET_DYNAMIC_RULES_COMMAND 3
#define PAUSE_COMMAND 4
#define START_COMMAND 5
#define GET_SAVED_RULES_COMMAND 6
#define GET_RULE_COMMAND 7
#define DELETE_MATCHING_RULE_COMMAND 8
#define REPLACE_SAVED_RULES_COMMAND 9
#define GET_FIREWALL_STATE_COMMAND 10
#define CLEAR_AUTOMATIC_RULES_COMMAND 11

#define ADS_GENL_NAME "kohmar_firewall"
#define ADS_GENL_VERSION 3
#define ADS_GENL_REQUEST 1
#define ADS_GENL_ATTR_COMMAND 1
#define ADS_GENL_ATTR_REPLY 2
#define ADS_GENL_ATTR_RULES 3
#define ADS_RULE_ANY_SOURCE 1u
#define ADS_RULE_ANY_DESTINATION 2u
#define ADS_RULES_PER_PAGE 64
#define ADS_MAX_SAVED_RULES 1024
#define ADS_MAX_AUTOMATIC_RULES 256

#define TCP_DROP_ALL_PORTS 1
#define TCP_DROP_SRC_PORT_ONLY 2
#define TCP_DROP_DEST_PORT_ONLY 3

#define _ICMP 1
#define _TCP 6
#define _UDP 17

#define _DROP 0
#define _ACCEPT 1

// The frame header and payload offset retain their original layout. A trailer in
// previously unused padding describes truncated captures and the observed hook.
#define ADS_FRAME_BYTES 2048
#define ADS_CAPTURE_BYTES 2000
#define ADS_CAPTURE_DEVICE "/dev/ads_sniff_mmap"
#define ADS_RING_VERSION 3
#define ADS_MAX_RING_BYTES (64 * 1024 * 1024)
struct AdsRingInfo {
  __u32 version;
  __u32 bytes;
};

struct AdsCaptureInfo {
  __u32 wire_length;
  __u32 direction; // Input and output bit mask. Zero means unknown.
  __aligned_u64 captured_at_ns;
  __aligned_u64 dropped_before;
};

/* Slot zero contains the publication cursor. Each data slot carries the
 * sequence number immediately before its capture trailer. */
struct AdsRingCounter {
  __u32 low;
  __u32 high;
};

struct AdsRingControl {
  __u32 head;
  __u32 version;
  struct AdsRingCounter sequence;
  struct AdsRingCounter dropped;
  __u32 publication;
};
#define ADS_FRAME_SEQUENCE_OFFSET (ADS_FRAME_BYTES - sizeof(struct AdsCaptureInfo) - sizeof(__u64))

struct MyPacket {
  unsigned int in_out;
  unsigned int src_ip;
  unsigned int dest_ip;
  int src_port; // 0~2^32
  int dest_port;
  unsigned int proto; // 0: all, 1: tcp, 2: udp 3: icmp

  bool urg;
  bool ack;
  bool syn;
  bool fin;
  bool rst;
  bool psh;
};

// Fixed-width Netlink payload. IPv4 addresses use host byte order.
struct Command {
  __s32 action;
  __s32 id_rule;
  __u32 in_out;
  __u32 src_ip;
  __u32 dest_ip;
  __s32 port_src;
  __s32 port_dest;
  __u32 proto;
  __u32 verdict;
  __u32 address_flags;
  __u32 list_offset;
  __u32 list_generation;
};

struct DynamicRuleFromKernel {
  __s32 id_rule;
  __u32 in_out;
  __u32 src_ip;
  __s32 src_port;
  __u32 dest_ip;
  __s32 dest_port;
  __u32 proto;
  __u32 action;
  __u32 address_flags;
};

struct AdsRuleLookup {
  __u32 found;
  struct DynamicRuleFromKernel rule;
};

struct AdsListedRule {
  struct DynamicRuleFromKernel rule;
  __u32 matched_low;
  __u32 matched_high;
};

struct AdsRulePage {
  __u32 generation;  // zero when the requested snapshot changed
  __u32 next_offset; // zero on the last page
  __u32 count;
  struct AdsListedRule rules[ADS_RULES_PER_PAGE];
};

struct AdsFirewallState {
  __u32 configured;
  __u32 enabled;
  __u32 policy_ready;
  __u32 owner_port;
  __u32 hooks_active;
};

#ifdef KERNEL_NETFILTER

#include <linux/list.h>

/*structure for firewall policies*/
struct RuleListItem {
  int id_rule;
  unsigned int in_out;
  unsigned int src_ip;      //
  int src_port;             // 0~2^32
  unsigned int dest_ip;
  int dest_port;
  unsigned int proto;  // 0: all, 1: tcp, 2: udp
  unsigned int action; // 0: for block, 1: for unblock
  unsigned int address_flags;
  unsigned long expires;
  struct ads_rule_stats *stats;
  struct list_head list;
};

#endif // KERNEL_NETFILTER

#ifndef KERNEL_NETFILTER

struct CommandToAds {
  int command;
  unsigned int in_out;
  char ip_src[15];
  char ip_dest[15];
  char host_src[100];
  char host_dest[100];
  int port_src;
  int port_dest;
  unsigned int proto;
  unsigned int action;
  int id_rule;
};

//#ifdef ADS_QT

#include "ConnectionTree.h"
#include "policy_rule.h"
#include <QByteArray>
//#endif

#include "utils/UnixSemaphore.h"
#include <vector>

#include "../Detection/domain/detector_results.h"
#include "../Detection/domain/training_state.h"

inline constexpr int LEARN_HTTP = int(detection::LearnProtocol::Http);
inline constexpr int LEARN_HTTPS = int(detection::LearnProtocol::Https);
inline constexpr int LEARN_FTP = int(detection::LearnProtocol::Ftp);
inline constexpr int LEARN_SSH = int(detection::LearnProtocol::Ssh);
inline constexpr int LEARN_TELNET = int(detection::LearnProtocol::Telnet);
inline constexpr int LEARN_ALL = int(detection::LearnProtocol::All);
inline constexpr int LEARN_OTHER = int(detection::LearnProtocol::Other);

//#endif // ADS_QT

#endif // KERNEL_NETFILTER

#endif // STRUCTS_H
