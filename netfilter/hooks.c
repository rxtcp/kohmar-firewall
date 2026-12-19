/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Staroletov, Chudov
 */

#include <linux/atomic.h>
#include <linux/module.h>
#include <linux/netdevice.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/rtnetlink.h>
#include <linux/skbuff.h>
#include <net/ip.h>
#include <net/netfilter/ipv4/nf_defrag_ipv4.h>

#ifdef ADS_HAS_NET_GSO_H
#include <net/gso.h>
#endif

#include "capture.h"
#include "hooks.h"
#include "ipv4_packet.h"
#include "policy.h"

static atomic64_t filtered_packets;
static atomic64_t allowed_packets;
static atomic64_t inbound_packets;
static atomic64_t outbound_packets;
static atomic64_t inbound_bytes;
static atomic64_t outbound_bytes;
static int min_packet_size;
static int active_ifindex;
static struct nf_hook_ops hooks[2];
static unsigned int hook_count;
static bool hooks_registered;
module_param_named(active_priority, hooks[0].priority, int, 0444);
module_param_named(active_output_priority, hooks[1].priority, int, 0444);

static void capture_frame(struct ads_capture_ring *ring, struct sk_buff *skb,
			  unsigned int direction)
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
		/* A skipped packet can change the state of a connection seen by ADS. */
		ads_capture_report_loss(ring);
	} else {
		ads_capture_packet(ring, skb, offset, bytes, direction);
	}
}

static void capture_frames(struct ads_capture_ring *ring, struct sk_buff *skb,
			   unsigned int direction)
{
	struct sk_buff *clone, *segments, *segment;

	if (!skb_is_gso(skb)) {
		capture_frame(ring, skb, direction);
		return;
	}

	/* Segment a copy for observation while preserving the original skb. */
	clone = skb_clone(skb, GFP_ATOMIC);
	if (!clone) {
		ads_capture_report_loss(ring);
		return;
	}
	segments = skb_gso_segment(clone, 0);
	if (IS_ERR_OR_NULL(segments)) {
		ads_capture_report_loss(ring);
	} else {
		for (segment = segments; segment; segment = segment->next)
			capture_frame(ring, segment, direction);
		kfree_skb_list(segments);
	}
	kfree_skb(clone);
}

static unsigned int capture_and_filter(struct sk_buff *skb, const struct net_device *device,
				       unsigned int direction, unsigned int second_direction,
				       bool observe)
{
	struct ads_capture_ring *ring;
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
	unsigned int verdict;
	bool fragmented;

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

	if ((protocol == 1 || protocol == 2) && !(ntohs(ip->frag_off) & IP_OFFSET) &&
	    ip_length + sizeof(port_buffer) <= packet_length) {
		ports = skb_header_pointer(skb, network_offset + ip_length, sizeof(port_buffer),
					   &port_buffer);
		if (ports) {
			src_port = ntohs(ports->source);
			dest_port = ntohs(ports->destination);
		}
	}

	fragmented = ip_is_fragment(ip);
	verdict = ads_policy_verdict(&(struct ads_policy_packet) {
		.direction = direction,
		.second_direction = second_direction,
		.protocol = protocol,
		.src_ip = ntohl(ip->saddr),
		.dest_ip = ntohl(ip->daddr),
		.src_port = src_port,
		.dest_port = dest_port,
		.fragmented = fragmented,
		.count = packet_count,
	});

	/* Count decisions once per hook, even when forwarding touches both directions. */
	if ((direction | second_direction) & 1) {
		atomic64_add(packet_count, &inbound_packets);
		atomic64_add(packet_length, &inbound_bytes);
	}
	if ((direction | second_direction) & 2) {
		atomic64_add(packet_count, &outbound_packets);
		atomic64_add(packet_length, &outbound_bytes);
	}
	if (verdict == NF_DROP)
		atomic64_add(packet_count, &filtered_packets);
	else
		atomic64_add(packet_count, &allowed_packets);
	ring = ads_capture_active();
	if (ring && observe) {
		if (fragmented)
			ads_capture_report_loss(ring);
		else
			capture_frames(ring, skb, direction | second_direction);
	}

	return verdict;
}

static unsigned int capture_hook(void *priv, struct sk_buff *skb, const struct nf_hook_state *state)
{
	switch (state->hook) {
	case NF_INET_PRE_ROUTING:
		return capture_and_filter(skb, state->in, 1, 0, true);
	case NF_INET_LOCAL_IN:
		return capture_and_filter(skb, state->in, 1, 0,
					  hook_count != 2 || !state->in ||
						  !(state->in->flags & IFF_LOOPBACK));
	case NF_INET_FORWARD: {
		const unsigned int directions = ads_forward_directions(
			READ_ONCE(active_ifindex), state->in ? state->in->ifindex : 0,
			state->out ? state->out->ifindex : 0);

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

static int interface_event(struct notifier_block *notifier, unsigned long event, void *information)
{
	const struct net_device *device = netdev_notifier_info_to_dev(information);

	if (event == NETDEV_UNREGISTER && dev_net(device) == &init_net &&
	    device->ifindex == READ_ONCE(active_ifindex))
		WRITE_ONCE(active_ifindex, 0);
	return NOTIFY_DONE;
}

static struct notifier_block interface_notifier = { .notifier_call = interface_event };

int ads_hooks_register_notifier(void)
{
	return register_netdevice_notifier(&interface_notifier);
}

void ads_hooks_unregister_notifier(void)
{
	unregister_netdevice_notifier(&interface_notifier);
}

int ads_hooks_select_interface(const char *name)
{
	const struct net_device *device;

	rtnl_lock();
	device = __dev_get_by_name(&init_net, name);
	if (device)
		WRITE_ONCE(active_ifindex, device->ifindex);
	rtnl_unlock();
	if (!device)
		return -ENODEV;
	return 0;
}

bool ads_hooks_have_interface(void)
{
	return READ_ONCE(active_ifindex) != 0;
}

void ads_hooks_set_min_packet_size(int size)
{
	WRITE_ONCE(min_packet_size, size);
}

s64 ads_hooks_filtered_count(void)
{
	return atomic64_read(&filtered_packets);
}

void ads_hooks_stats(struct seq_file *output)
{
	seq_printf(output, "traffic_in_packets %lld\ntraffic_out_packets %lld\n"
		   "traffic_in_bytes %lld\ntraffic_out_bytes %lld\n"
		   "traffic_allowed %lld\ntraffic_blocked %lld\n",
		   atomic64_read(&inbound_packets), atomic64_read(&outbound_packets),
		   atomic64_read(&inbound_bytes), atomic64_read(&outbound_bytes),
		   atomic64_read(&allowed_packets), atomic64_read(&filtered_packets));
}

int ads_hooks_start(int target, int priority)
{
	int ret;

	atomic64_set(&filtered_packets, 0);
	atomic64_set(&allowed_packets, 0);
	atomic64_set(&inbound_packets, 0);
	atomic64_set(&outbound_packets, 0);
	atomic64_set(&inbound_bytes, 0);
	atomic64_set(&outbound_bytes, 0);
	hook_count = target < 0 ? 2 : 1;
	hooks[0].pf = NFPROTO_IPV4;
	hooks[0].hook = capture_hook;
	hooks[0].priority = priority;
	hooks[0].hooknum = target < 0 ? NF_INET_LOCAL_IN : target;
	if (hook_count == 2) {
		hooks[1] = hooks[0];
		hooks[1].hooknum = NF_INET_LOCAL_OUT;
	}

	ret = nf_defrag_ipv4_enable(&init_net);
	if (ret)
		return ret;
	/* At these hooks the reassembler runs at NF_IP_PRI_CONNTRACK_DEFRAG. */
	if (hooks[0].hooknum == NF_INET_PRE_ROUTING || hooks[0].hooknum == NF_INET_LOCAL_OUT)
		hooks[0].priority = max(priority, NF_IP_PRI_CONNTRACK_DEFRAG + 1);
	if (hook_count == 2)
		hooks[1].priority = max(priority, NF_IP_PRI_CONNTRACK_DEFRAG + 1);
	ret = nf_register_net_hooks(&init_net, hooks, hook_count);
	if (ret)
		goto disable_defrag;

	hooks_registered = true;
	return 0;

disable_defrag:
	synchronize_net();
	nf_defrag_ipv4_disable(&init_net);
	return ret;
}

void ads_hooks_stop(void)
{
	if (!hooks_registered)
		return;

	nf_unregister_net_hooks(&init_net, hooks, hook_count);
	synchronize_net();
	nf_defrag_ipv4_disable(&init_net);
	hooks_registered = false;
}
