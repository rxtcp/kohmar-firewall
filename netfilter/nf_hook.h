/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Staroletov, Chudov
 */

#ifndef NF_HOOK_H_
#define NF_HOOK_H_

#include "ipv4_packet.h"

static unsigned int capture_and_filter(struct sk_buff *skb,
                                       const struct net_device *device,
                                       unsigned int direction)
{
  struct iphdr ip_buffer;
  const struct iphdr *ip;
  struct RuleListItem *rule;
  struct {
    __be16 source;
    __be16 destination;
  } port_buffer;
  const typeof(port_buffer) *ports;
  int network_offset;
  int ip_length;
  unsigned int packet_length;
  unsigned int protocol;
  int src_port = -1, dest_port = -1;
  unsigned int verdict = NF_ACCEPT;

  if (!skb || !device || strcmp(device->name, ifdev))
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
    spin_lock_bh(&policy_lock);
    list_for_each_entry(rule, &policy_list.list, list) {
      if (rule->in_out != direction ||
          (rule->proto && rule->proto != protocol) ||
          (!(rule->address_flags & ADS_RULE_ANY_SOURCE) && rule->src_ip != ntohl(ip->saddr)) ||
          (!(rule->address_flags & ADS_RULE_ANY_DESTINATION) && rule->dest_ip != ntohl(ip->daddr)) ||
          (rule->src_port != -1 && rule->src_port != src_port) ||
          (rule->dest_port != -1 && rule->dest_port != dest_port))
        continue;

      verdict = rule->action == _DROP ? NF_DROP : NF_ACCEPT;
      break;
    }
    spin_unlock_bh(&policy_lock);
  }

  if (verdict == NF_ACCEPT &&
      packet_length >= READ_ONCE(min_packet_size) &&
      mmap_capture_packet(mmap_rx, skb, network_offset, packet_length, direction))
    atomic_inc(&got_p);

  return verdict;
}

static unsigned int capture_hook(void *priv, struct sk_buff *skb,
                                 const struct nf_hook_state *state)
{
  switch (state->hook) {
  case NF_INET_PRE_ROUTING:
  case NF_INET_LOCAL_IN:
    return capture_and_filter(skb, state->in, 1);
  case NF_INET_FORWARD:
    if (state->in && !strcmp(state->in->name, ifdev))
      return capture_and_filter(skb, state->in, 1);
    fallthrough;
  default:
    return capture_and_filter(skb, state->out, 2);
  }
}

#endif
