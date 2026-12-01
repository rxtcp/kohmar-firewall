#ifndef ADS_IPV4_PACKET_H
#define ADS_IPV4_PACKET_H

#include <linux/in.h>
#include <linux/ip.h>
#include <linux/skbuff.h>

/* BIG TCP stores zero in tot_len when the aggregate cannot fit that field. */
static inline unsigned int ads_ipv4_length(const struct sk_buff *skb,
                                           const struct iphdr *ip,
                                           unsigned int network_offset)
{
  unsigned int length = ntohs(ip->tot_len);

  if (!length && ip->protocol == IPPROTO_TCP && skb_is_gso(skb) && skb_is_gso_tcp(skb))
    return skb->len - network_offset;
  return length;
}

static inline unsigned int ads_forward_directions(int active, int input, int output)
{
  return (active && input == active ? 1u : 0u) |
         (active && output == active ? 2u : 0u);
}

#endif
