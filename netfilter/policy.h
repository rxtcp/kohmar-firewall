#ifndef ADS_POLICY_H
#define ADS_POLICY_H

#include <linux/types.h>

struct AdsFirewallState;
struct AdsRuleLookup;
struct AdsRulePage;
struct Command;
struct DynamicRuleFromKernel;
struct sock;

struct ads_policy_packet {
	u32 src_ip;
	u32 dest_ip;
	int src_port;
	int dest_port;
	unsigned int protocol;
	unsigned int direction;
	unsigned int second_direction;
	unsigned int count;
	bool fragmented;
};

bool ads_policy_filter_configured(void);
bool ads_policy_ready(void);
void ads_policy_configure_filter(bool enabled);
void ads_policy_reset_counters(void);
s64 ads_policy_unclassified_drops(void);
/* Packet context: holds RCU for a single traversal and may count a match. */
unsigned int ads_policy_verdict(const struct ads_policy_packet *packet);

void ads_policy_release_owners(void);
void ads_policy_destroy(void);
void ads_policy_expire(void);
void ads_policy_owner_closed(u32 port);
/* Page and lookup output buffers start zeroed. */
void ads_policy_read_page(bool dynamic, u32 offset, u32 generation,
			  struct AdsRulePage *page);
void ads_policy_lookup(int id, struct AdsRuleLookup *result);
/* Fills the policy fields. The caller supplies the hook status. */
void ads_policy_read_state(struct AdsFirewallState *state);
bool ads_policy_apply(const struct Command *command, const struct DynamicRuleFromKernel *rules,
		      unsigned int count, struct sock *sender, u32 port);

#endif
