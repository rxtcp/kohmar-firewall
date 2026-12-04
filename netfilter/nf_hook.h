/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Staroletov, Chudov
 */

#ifndef NF_HOOK_H_
#define NF_HOOK_H_

#include "ipv4_packet.h"
#if __has_include(<net/gso.h>)
#include <net/gso.h>
#endif

static void capture_frame(struct sk_buff *skb, unsigned int direction)
{
  const int offset = skb_network_offset(skb);
  struct iphdr ip_buffer;
  const struct iphdr *ip;
  unsigned int bytes;

  if (offset < 0 || offset > skb->len)
    return;
  ip = skb_header_pointer(skb, offset, sizeof(ip_buffer), &ip_buffer);
  if (!ip)
    return;
  bytes = ads_ipv4_length(skb, ip, offset);
  if (bytes < ip->ihl * 4 || bytes > skb->len - offset)
    return;
  if (bytes < READ_ONCE(min_packet_size)) {
    // A skipped packet can change the state of a connection seen by ADS.
    report_capture_loss(mmap_rx);
  } else if (mmap_capture_packet(mmap_rx, skb, offset, bytes, direction)) {
    atomic64_inc(&got_p);
  }
}

static void capture_frames(struct sk_buff *skb, unsigned int direction)
{
  struct sk_buff *clone, *segments, *segment;

  if (!skb_is_gso(skb)) {
    capture_frame(skb, direction);
    return;
  }

  /* Segment a copy for observation while preserving the original skb. */
  clone = skb_clone(skb, GFP_ATOMIC);
  if (!clone) {
    report_capture_loss(mmap_rx);
    return;
  }
  segments = skb_gso_segment(clone, 0);
  if (IS_ERR_OR_NULL(segments)) {
    report_capture_loss(mmap_rx);
  } else {
    for (segment = segments; segment; segment = segment->next)
      capture_frame(segment, direction);
    kfree_skb_list(segments);
  }
  kfree_skb(clone);
}

static unsigned int capture_and_filter(struct sk_buff *skb,
                                       const struct net_device *device,
                                       unsigned int direction,
                                       unsigned int second_direction,
                                       bool observe)
{
  struct iphdr ip_buffer;
  const struct iphdr *ip;
  struct {
    __be16 source;
    __be16 destination;
  } port_buffer;
  const typeof(port_buffer) *ports;
  int network_offset;
  int ip_length;
  unsigned int packet_length;
  unsigned int protocol;
  unsigned int packet_count;
  int src_port = -1, dest_port = -1;
  unsigned int verdict = NF_ACCEPT;

  if (!skb || !device || device->ifindex != READ_ONCE(active_ifindex))
    return NF_ACCEPT;

  network_offset = skb_network_offset(skb);
  if (network_offset < 0 || network_offset > skb->len)
    return NF_ACCEPT;
  ip = skb_header_pointer(skb, network_offset, sizeof(ip_buffer), &ip_buffer);
  if (!ip || ip->version != 4 || ip->ihl < 5)
    return NF_ACCEPT;

  ip_length = ip->ihl * 4;
  packet_length = ads_ipv4_length(skb, ip, network_offset);
  if (packet_length < ip_length || packet_length > skb->len - network_offset)
    return NF_ACCEPT;
  packet_count = skb_is_gso(skb) ? max_t(unsigned int, skb_shinfo(skb)->gso_segs, 1) : 1;

  switch (ip->protocol) {
  case IPPROTO_TCP:
    protocol = 1;
    break;
  case IPPROTO_UDP:
    protocol = 2;
    break;
  case IPPROTO_ICMP:
    protocol = 3;
    break;
  default:
    protocol = 0;
  }

  if ((protocol == 1 || protocol == 2) &&
      !(ntohs(ip->frag_off) & IP_OFFSET) &&
      ip_length + sizeof(port_buffer) <= packet_length) {
    ports = skb_header_pointer(skb, network_offset + ip_length,
                               sizeof(port_buffer), &port_buffer);
    if (ports) {
      src_port = ntohs(ports->source);
      dest_port = ntohs(ports->destination);
    }
  }

  if (READ_ONCE(drop) && READ_ONCE(run_pause)) {
    struct ads_policy_snapshot *snapshot;
    unsigned int i;

    rcu_read_lock();
    snapshot = rcu_dereference(active_policy);
    if (!snapshot || !snapshot->ready) {
      verdict = NF_DROP;
      goto unlock_policy;
    }
    for (i = 0; i < snapshot->count; ++i) {
      struct ads_policy_entry *entry = &snapshot->entries[i];
      const struct DynamicRuleFromKernel *rule = &entry->rule;

      if (rule->id_rule < 0 && (snapshot->automatic_epoch != READ_ONCE(automatic_epoch) ||
                              time_after_eq(jiffies, entry->expires)))
        continue;
      if ((rule->in_out != direction && rule->in_out != second_direction) ||
          (rule->proto && rule->proto != protocol) ||
          (!(rule->address_flags & ADS_RULE_ANY_SOURCE) && rule->src_ip != ntohl(ip->saddr)) ||
          (!(rule->address_flags & ADS_RULE_ANY_DESTINATION) && rule->dest_ip != ntohl(ip->daddr)))
        continue;
      if ((protocol == 1 || protocol == 2) && (ip_is_fragment(ip) || src_port < 0) &&
          (rule->src_port != -1 || rule->dest_port != -1)) {
        /* Neither a fragment nor a missing transport header can establish an
         * allow match. Keep potentially matching drop rules fail-closed.
         */
        if (rule->action == _DROP) {
          atomic64_add(packet_count, &unclassified_drops);
          verdict = NF_DROP;
          break;
        }
        continue;
      }
      if ((rule->src_port != -1 && rule->src_port != src_port) ||
          (rule->dest_port != -1 && rule->dest_port != dest_port))
        continue;

      verdict = rule->action == _DROP ? NF_DROP : NF_ACCEPT;
      atomic64_add(packet_count, &entry->stats->matched);
      break;
    }
unlock_policy:
    rcu_read_unlock();
  }

  if (verdict == NF_DROP)
    atomic64_add(packet_count, &filtered_packets);
  if (mmap_rx && observe) {
    if (ip_is_fragment(ip))
      report_capture_loss(mmap_rx);
    else
      capture_frames(skb, direction | second_direction);
  }

  return verdict;
}

static unsigned int capture_hook(void *priv, struct sk_buff *skb,
                                 const struct nf_hook_state *state)
{
  switch (state->hook) {
  case NF_INET_PRE_ROUTING:
    return capture_and_filter(skb, state->in, 1, 0, true);
  case NF_INET_LOCAL_IN:
    return capture_and_filter(skb, state->in, 1, 0,
                             hook_count != 2 || !state->in || !(state->in->flags & IFF_LOOPBACK));
  case NF_INET_FORWARD: {
    const unsigned int directions = ads_forward_directions(READ_ONCE(active_ifindex),
          state->in ? state->in->ifindex : 0, state->out ? state->out->ifindex : 0);

    if (directions & 1)
      return capture_and_filter(skb, state->in, 1, directions & 2, true);
    if (directions & 2)
      return capture_and_filter(skb, state->out, 2, 0, true);
    return NF_ACCEPT;
  }
  default:
    return capture_and_filter(skb, state->out, 2, 0, true);
  }
}

#endif
