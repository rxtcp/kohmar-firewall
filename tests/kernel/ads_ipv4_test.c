#include <linux/errno.h>
#include <linux/module.h>

#include "../../netfilter/ipv4_packet.h"
#include "../wire_layout.h"

static int __init test_ipv4_length(void)
{
  const unsigned int offset = 16;
  const unsigned int length = 90000;
  struct sk_buff *skb = alloc_skb(offset + length, GFP_KERNEL);
  struct iphdr *ip;
  int result = -EINVAL;

  if (ads_forward_directions(3, 3, 3) != 3 || ads_forward_directions(3, 3, 4) != 1 ||
      ads_forward_directions(3, 2, 3) != 2 || ads_forward_directions(3, 5, 6) != 0 ||
      ads_forward_directions(0, 0, 0) != 0) {
    kfree_skb(skb);
    pr_err("ADS forwarded packet direction regression\n");
    return -EINVAL;
  }
  if (!skb)
    return -ENOMEM;
  skb_put(skb, offset + length);
  skb_set_network_header(skb, offset);
  ip = ip_hdr(skb);
  ip->protocol = IPPROTO_TCP;
  ip->tot_len = 0;
  if (ads_ipv4_length(skb, ip, offset) != 0)
    goto out;

  skb_shinfo(skb)->gso_size = 1460;
  skb_shinfo(skb)->gso_type = SKB_GSO_TCPV4;
  if (ads_ipv4_length(skb, ip, offset) != length)
    goto out;

  ip->tot_len = htons(2000);
  if (ads_ipv4_length(skb, ip, offset) != 2000)
    goto out;

  ip->tot_len = 0;
  ip->protocol = IPPROTO_UDP;
  skb_shinfo(skb)->gso_type = SKB_GSO_UDP_L4;
  if (ads_ipv4_length(skb, ip, offset) != 0)
    goto out;
  result = 0;

out:
  if (result)
    pr_err("ADS IPv4 length regression\n");
  kfree_skb(skb);
  return result;
}

static void __exit test_ipv4_length_exit(void) {}

module_init(test_ipv4_length);
module_exit(test_ipv4_length_exit);
MODULE_LICENSE("GPL");
