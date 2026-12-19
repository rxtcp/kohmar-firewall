/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Staroletov, Chudov
 */

#include <linux/atomic.h>
#include <linux/jiffies.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/netfilter.h>
#include <linux/rcupdate.h>
#include <linux/refcount.h>
#include <linux/slab.h>
#include <net/sock.h>

#include "../KernelAbi/ads_abi.h"
#include "policy.h"

static atomic64_t unclassified_drops;
static bool drop;
static bool run_pause = true;

struct ads_rule {
	int id_rule;
	unsigned int in_out;
	unsigned int src_ip;
	int src_port;
	unsigned int dest_ip;
	int dest_port;
	unsigned int proto;
	unsigned int action;
	unsigned int address_flags;
	unsigned long expires;
	struct ads_rule_stats *stats;
	struct list_head list;
};

struct ads_rule_stats {
	atomic64_t matched;
	refcount_t refs;
};

struct ads_policy_entry {
	struct DynamicRuleFromKernel rule;
	unsigned long expires;
	struct ads_rule_stats *stats;
};

struct ads_policy_snapshot {
	struct rcu_head rcu;
	u32 automatic_epoch;
	unsigned int count;
	bool ready;
	struct ads_policy_entry entries[];
};

static LIST_HEAD(policy_list);
static struct ads_policy_snapshot __rcu *active_policy;
static DEFINE_MUTEX(policy_updates);
static u32 policy_generation[2] = { 1, 1 };
static bool policy_ready;
static bool ordered_snapshot;
struct ads_policy_owner {
	struct sock *socket;
	u32 port;
};
static struct ads_policy_owner policy_owner;
static struct ads_policy_owner automatic_owner;
static u32 automatic_epoch;
static unsigned int automatic_rule_count;
static unsigned int saved_rule_count;

static bool owner_permits(const struct ads_policy_owner *owner, const struct sock *sender)
{
	return !owner->socket || owner->socket == sender;
}

static void claim_owner(struct ads_policy_owner *owner, struct sock *sender, u32 port)
{
	if (owner->socket)
		return;
	sock_hold(sender);
	owner->socket = sender;
	owner->port = port;
}

static void release_owner(struct ads_policy_owner *owner)
{
	if (owner->socket)
		sock_put(owner->socket);
	*owner = (struct ads_policy_owner) {};
}

static bool valid_address(u32 address, u32 flags, u32 any, unsigned int shift)
{
	u32 bits = ADS_RULE_HOST_BITS(flags, shift);

	if (flags & any)
		return !address && !bits;
	return !(address & ((1U << bits) - 1));
}

static bool valid_rule(const struct Command *command)
{
	return (command->in_out == 1 || command->in_out == 2) && command->port_src >= -1 &&
	       command->port_src <= 65535 && command->port_dest >= -1 &&
	       command->port_dest <= 65535 && command->proto <= 3 && command->verdict <= 1 &&
	       (command->proto != 3 || (command->port_src == -1 && command->port_dest == -1)) &&
	       !(command->address_flags & ~ADS_RULE_FLAGS) &&
	       valid_address(command->src_ip, command->address_flags,
			     ADS_RULE_ANY_SOURCE, ADS_RULE_SOURCE_SHIFT) &&
	       valid_address(command->dest_ip, command->address_flags,
			     ADS_RULE_ANY_DESTINATION, ADS_RULE_DESTINATION_SHIFT);
}

static void set_rule(struct ads_rule *rule, const struct Command *command)
{
	rule->id_rule = command->id_rule;
	rule->in_out = command->in_out;
	rule->src_ip = command->src_ip;
	rule->dest_ip = command->dest_ip;
	rule->src_port = command->port_src;
	rule->dest_port = command->port_dest;
	rule->proto = command->proto;
	rule->action = command->verdict;
	rule->address_flags = command->address_flags;
}

static bool rule_matches(const struct ads_rule *rule, const struct Command *command)
{
	return rule->in_out == command->in_out && rule->src_ip == command->src_ip &&
	       rule->dest_ip == command->dest_ip && rule->src_port == command->port_src &&
	       rule->dest_port == command->port_dest && rule->proto == command->proto &&
	       rule->action == command->verdict && rule->address_flags == command->address_flags;
}

static void advance_generation(int id)
{
	u32 *generation = &policy_generation[id < 0];

	if (++*generation == 0)
		*generation = 1;
}

static struct DynamicRuleFromKernel wire_rule(const struct ads_rule *rule)
{
	return (struct DynamicRuleFromKernel) {
		.id_rule = rule->id_rule,
		.in_out = rule->in_out,
		.src_ip = rule->src_ip,
		.src_port = rule->src_port,
		.dest_ip = rule->dest_ip,
		.dest_port = rule->dest_port,
		.proto = rule->proto,
		.action = rule->action,
		.address_flags = rule->address_flags,
	};
}

static struct ads_policy_snapshot *allocate_policy(unsigned int count)
{
	return kvzalloc(struct_size((struct ads_policy_snapshot *)NULL, entries, count),
			GFP_KERNEL);
}

static struct ads_rule_stats *new_stats(void)
{
	struct ads_rule_stats *stats = kzalloc(sizeof(*stats), GFP_KERNEL);

	if (stats)
		refcount_set(&stats->refs, 1);
	return stats;
}

static void put_stats(struct ads_rule_stats *stats)
{
	if (refcount_dec_and_test(&stats->refs))
		kfree(stats);
}

static void free_rule(struct ads_rule *rule)
{
	put_stats(rule->stats);
	kfree(rule);
}

static void free_policy(struct rcu_head *head)
{
	struct ads_policy_snapshot *snapshot = container_of(head, struct ads_policy_snapshot, rcu);
	unsigned int i;

	for (i = 0; i < snapshot->count; ++i)
		put_stats(snapshot->entries[i].stats);
	kvfree(snapshot);
}

/* Readers see a complete policy for the lifetime of a packet traversal. */
static void publish_policy(struct ads_policy_snapshot *snapshot)
{
	struct ads_policy_snapshot *retired;
	const struct ads_rule *rule;

	snapshot->ready = policy_ready;
	snapshot->automatic_epoch = automatic_epoch;
	list_for_each_entry(rule, &policy_list, list) {
		refcount_inc(&rule->stats->refs);
		snapshot->entries[snapshot->count++] = (struct ads_policy_entry) {
			.rule = wire_rule(rule),
			.expires = rule->expires,
			.stats = rule->stats,
		};
	}
	retired = rcu_replace_pointer(active_policy, snapshot, lockdep_is_held(&policy_updates));
	if (retired)
		call_rcu(&retired->rcu, free_policy);
}

static bool change_rule(const struct Command *command, struct sock *sender, u32 port)
{
	struct ads_rule *rule, *existing = NULL;
	struct ads_policy_snapshot *snapshot;
	struct list_head *position = &policy_list;
	const bool matching_delete = command->action == DELETE_MATCHING_RULE_COMMAND;
	const unsigned int count = saved_rule_count + automatic_rule_count;

	if (command->id_rule == 0 ||
	    (command->action != DELETE_RULE_COMMAND && !valid_rule(command)))
		return false;
	if (command->id_rule > 0 && policy_owner.socket)
		return false;
	if (command->id_rule < 0 && !owner_permits(&automatic_owner, sender))
		return false;

	list_for_each_entry(rule, &policy_list, list) {
		/* An ordered snapshot can contain priorities independent of the IDs. */
		if (position == &policy_list && command->id_rule > 0 &&
		    (rule->id_rule < 0 || (!ordered_snapshot && rule->id_rule > command->id_rule)))
			position = &rule->list;
		if (rule->id_rule == command->id_rule)
			existing = rule;
		else if (command->action != DELETE_RULE_COMMAND && !matching_delete &&
			 rule_matches(rule, command))
			return false;
	}

	switch (command->action) {
	case ADD_RULE_COMMAND:
		if (existing)
			return rule_matches(existing, command);
		if (command->id_rule < 0 && automatic_rule_count >= ADS_MAX_AUTOMATIC_RULES)
			return false;
		if (command->id_rule > 0 && saved_rule_count >= ADS_MAX_SAVED_RULES)
			return false;
		rule = kmalloc(sizeof(*rule), GFP_KERNEL);
		if (!rule)
			return false;
		rule->stats = new_stats();
		if (!rule->stats) {
			kfree(rule);
			return false;
		}
		snapshot = allocate_policy(count + 1);
		if (!snapshot) {
			free_rule(rule);
			return false;
		}
		set_rule(rule, command);
		rule->expires = command->id_rule < 0 ? jiffies + 10 * 60 * HZ : 0;
		list_add_tail(&rule->list, position);
		if (command->id_rule < 0) {
			claim_owner(&automatic_owner, sender, port);
			++automatic_rule_count;
		} else {
			++saved_rule_count;
		}
		break;
	case UPDATE_RULE_COMMAND:
		if (!existing)
			return false;
		if (rule_matches(existing, command))
			return true;
		snapshot = allocate_policy(count);
		if (!snapshot)
			return false;
		rule = existing;
		{
			struct ads_rule_stats *stats = new_stats();

			if (!stats) {
				kvfree(snapshot);
				return false;
			}
			put_stats(rule->stats);
			rule->stats = stats;
		}
		set_rule(existing, command);
		if (command->id_rule < 0)
			existing->expires = jiffies + 10 * 60 * HZ;
		break;
	case DELETE_MATCHING_RULE_COMMAND:
		if (existing && !rule_matches(existing, command))
			return true;
		fallthrough;
	case DELETE_RULE_COMMAND:
		if (!existing)
			return true;
		snapshot = allocate_policy(count - 1);
		if (!snapshot)
			return false;
		list_del(&existing->list);
		free_rule(existing);
		if (command->id_rule < 0)
			--automatic_rule_count;
		else
			--saved_rule_count;
		break;
	default:
		return false;
	}
	publish_policy(snapshot);
	advance_generation(command->id_rule);
	return true;
}

static void expire_automatic_rules(void)
{
	struct ads_rule *rule, *next;

	list_for_each_entry_safe(rule, next, &policy_list, list) {
		if (rule->id_rule > 0 || time_before(jiffies, rule->expires))
			continue;
		list_del(&rule->list);
		free_rule(rule);
		--automatic_rule_count;
		advance_generation(-1);
	}
}

static void clear_automatic_rules(void)
{
	struct ads_rule *rule, *next;

	release_owner(&automatic_owner);
	WRITE_ONCE(automatic_epoch, automatic_epoch + 1);
	list_for_each_entry_safe(rule, next, &policy_list, list) {
		if (rule->id_rule < 0) {
			list_del(&rule->list);
			free_rule(rule);
		}
	}
	automatic_rule_count = 0;
	advance_generation(-1);
}

static bool replace_saved_rules(const struct DynamicRuleFromKernel *entries, unsigned int count,
				struct sock *sender, u32 port)
{
	struct ads_rule *rule, *next, *installed;
	struct ads_policy_snapshot *snapshot;
	LIST_HEAD(replacement);
	LIST_HEAD(retired);
	unsigned int i;
	bool accepted = false;

	if (!entries || !owner_permits(&policy_owner, sender) || count > ADS_MAX_SAVED_RULES)
		return false;
	if (policy_ready && count == saved_rule_count) {
		i = 0;
		list_for_each_entry(rule, &policy_list, list) {
			struct DynamicRuleFromKernel installed;

			if (i == count)
				break;
			installed = wire_rule(rule);
			if (memcmp(&entries[i], &installed, sizeof(installed)))
				break;
			i++;
		}
		if (i == count) {
			claim_owner(&policy_owner, sender, port);
			return true;
		}
	}
	for (i = 0; i < count; ++i) {
		const struct DynamicRuleFromKernel *entry = &entries[i];
		const struct Command command = {
			.id_rule = entry->id_rule,
			.in_out = entry->in_out,
			.src_ip = entry->src_ip,
			.dest_ip = entry->dest_ip,
			.port_src = entry->src_port,
			.port_dest = entry->dest_port,
			.proto = entry->proto,
			.verdict = entry->action,
			.address_flags = entry->address_flags,
		};

		if (command.id_rule <= 0 || !valid_rule(&command))
			goto free_rules;
		list_for_each_entry(rule, &replacement, list)
			if (rule->id_rule == command.id_rule)
				goto free_rules;
		rule = kzalloc(sizeof(*rule), GFP_KERNEL);
		if (!rule)
			goto free_rules;
		list_for_each_entry(installed, &policy_list, list) {
			if (installed->id_rule == command.id_rule &&
			    rule_matches(installed, &command)) {
				rule->stats = installed->stats;
				refcount_inc(&rule->stats->refs);
				break;
			}
		}
		if (!rule->stats)
			rule->stats = new_stats();
		if (!rule->stats) {
			kfree(rule);
			goto free_rules;
		}
		set_rule(rule, &command);
		list_add_tail(&rule->list, &replacement);
	}

	snapshot = allocate_policy(count + automatic_rule_count);
	if (!snapshot)
		goto free_rules;
	list_for_each_entry_safe(rule, next, &policy_list, list) {
		if (rule->id_rule < 0)
			break;
		list_move_tail(&rule->list, &retired);
	}
	list_splice_init(&replacement, &policy_list);
	policy_ready = true;
	ordered_snapshot = count > 0;
	claim_owner(&policy_owner, sender, port);
	saved_rule_count = count;
	publish_policy(snapshot);
	advance_generation(1);
	accepted = true;

free_rules:
	list_for_each_entry_safe(rule, next, &replacement, list) {
		list_del(&rule->list);
		free_rule(rule);
	}
	list_for_each_entry_safe(rule, next, &retired, list) {
		list_del(&rule->list);
		free_rule(rule);
	}
	return accepted;
}

void ads_policy_read_page(bool dynamic, u32 list_offset, u32 generation, struct AdsRulePage *page)
{
	const struct ads_rule *rule;
	u32 offset = 0;

	mutex_lock(&policy_updates);
	if (!generation || generation == policy_generation[dynamic]) {
		page->generation = policy_generation[dynamic];
		list_for_each_entry(rule, &policy_list, list) {
			u64 matched;

			if ((rule->id_rule < 0) != dynamic || offset++ < list_offset)
				continue;
			if (page->count == ADS_RULES_PER_PAGE) {
				page->next_offset = list_offset + page->count;
				break;
			}
			page->rules[page->count].rule = wire_rule(rule);
			matched = atomic64_read(&rule->stats->matched);
			page->rules[page->count].matched_low = lower_32_bits(matched);
			page->rules[page->count].matched_high = upper_32_bits(matched);
			page->count++;
		}
	}
	mutex_unlock(&policy_updates);
}

void ads_policy_lookup(int id, struct AdsRuleLookup *result)
{
	const struct ads_rule *rule;

	mutex_lock(&policy_updates);
	list_for_each_entry(rule, &policy_list, list) {
		if (rule->id_rule == id) {
			result->found = 1;
			result->rule = wire_rule(rule);
			break;
		}
	}
	mutex_unlock(&policy_updates);
}

void ads_policy_read_state(struct AdsFirewallState *state)
{
	mutex_lock(&policy_updates);
	state->configured = READ_ONCE(drop);
	state->enabled = READ_ONCE(run_pause);
	state->policy_ready = policy_ready;
	state->owner_port = policy_owner.port;
	mutex_unlock(&policy_updates);
}

void ads_policy_expire(void)
{
	mutex_lock(&policy_updates);
	expire_automatic_rules();
	mutex_unlock(&policy_updates);
}

bool ads_policy_apply(const struct Command *command, const struct DynamicRuleFromKernel *rules,
		      unsigned int count, struct sock *sender, u32 port)
{
	bool success = false;

	mutex_lock(&policy_updates);
	if (owner_permits(&policy_owner, sender)) {
		switch (command->action) {
		case REPLACE_SAVED_RULES_COMMAND:
			success = replace_saved_rules(rules, count, sender, port);
			break;
		case ADD_RULE_COMMAND:
		case UPDATE_RULE_COMMAND:
		case DELETE_RULE_COMMAND:
		case DELETE_MATCHING_RULE_COMMAND:
			success = change_rule(command, sender, port);
			break;
		case CLEAR_AUTOMATIC_RULES_COMMAND:
			if (owner_permits(&automatic_owner, sender)) {
				clear_automatic_rules();
				success = true;
			}
			break;
		case ENABLE_PROTECTION_COMMAND:
			/* Unlike START, arm a capture-only configuration, but only
			 * for the socket which published the current policy.
			 */
			if (policy_ready && policy_owner.socket == sender) {
				WRITE_ONCE(drop, true);
				WRITE_ONCE(run_pause, true);
				success = true;
			}
			break;
		case START_COMMAND:
		case PAUSE_COMMAND:
			WRITE_ONCE(run_pause, command->action == START_COMMAND);
			success = true;
			break;
		}
	}
	mutex_unlock(&policy_updates);

	return success;
}

void ads_policy_owner_closed(u32 port)
{
	mutex_lock(&policy_updates);
	/* Release notifications can arrive after the numeric port is available
	 * again. Verify that the socket holding the lease was actually closed.
	 */
	if (policy_owner.socket && policy_owner.port == port &&
	    sock_flag(policy_owner.socket, SOCK_DEAD))
		release_owner(&policy_owner);
	if (automatic_owner.socket && automatic_owner.port == port &&
	    sock_flag(automatic_owner.socket, SOCK_DEAD))
		clear_automatic_rules();
	mutex_unlock(&policy_updates);
}

bool ads_policy_filter_configured(void)
{
	return READ_ONCE(drop);
}

bool ads_policy_ready(void)
{
	bool ready;

	/* Wait for the first ready snapshot to be published before enabling hooks. */
	mutex_lock(&policy_updates);
	ready = policy_ready;
	mutex_unlock(&policy_updates);
	return ready;
}

void ads_policy_configure_filter(bool enabled)
{
	WRITE_ONCE(drop, enabled);
}

s64 ads_policy_unclassified_drops(void)
{
	return atomic64_read(&unclassified_drops);
}

void ads_policy_reset_counters(void)
{
	atomic64_set(&unclassified_drops, 0);
}

unsigned int ads_policy_verdict(const struct ads_policy_packet *packet)
{
	const struct ads_policy_snapshot *snapshot;
	unsigned int verdict = NF_ACCEPT;
	unsigned int i;

	if (!READ_ONCE(drop) || !READ_ONCE(run_pause))
		return NF_ACCEPT;

	rcu_read_lock();
	snapshot = rcu_dereference(active_policy);
	if (!snapshot || !snapshot->ready) {
		verdict = NF_DROP;
		goto unlock_policy;
	}
	for (i = 0; i < snapshot->count; ++i) {
		const struct ads_policy_entry *entry = &snapshot->entries[i];
		const struct DynamicRuleFromKernel *rule = &entry->rule;

		if (rule->id_rule < 0 && (snapshot->automatic_epoch != READ_ONCE(automatic_epoch) ||
					  time_after_eq(jiffies, entry->expires)))
			continue;
		if ((rule->address_flags & ADS_RULE_DISABLED) ||
		    (rule->in_out != packet->direction &&
		     rule->in_out != packet->second_direction) ||
		    (rule->proto && rule->proto != packet->protocol) ||
		    (!(rule->address_flags & ADS_RULE_ANY_SOURCE) &&
		     ((rule->src_ip ^ packet->src_ip) >>
		      ADS_RULE_HOST_BITS(rule->address_flags, ADS_RULE_SOURCE_SHIFT))) ||
		    (!(rule->address_flags & ADS_RULE_ANY_DESTINATION) &&
		     ((rule->dest_ip ^ packet->dest_ip) >>
		      ADS_RULE_HOST_BITS(rule->address_flags, ADS_RULE_DESTINATION_SHIFT))))
			continue;
		if ((packet->protocol == 1 || packet->protocol == 2) &&
		    (packet->fragmented || packet->src_port < 0) &&
		    (rule->src_port != -1 || rule->dest_port != -1)) {
			/* Neither a fragment nor a missing transport header can establish an
			 * allow match. Keep potentially matching drop rules fail-closed.
			 */
			if (rule->action == _DROP) {
				atomic64_add(packet->count, &unclassified_drops);
				verdict = NF_DROP;
				break;
			}
			continue;
		}
		if ((rule->src_port != -1 && rule->src_port != packet->src_port) ||
		    (rule->dest_port != -1 && rule->dest_port != packet->dest_port))
			continue;

		verdict = rule->action == _DROP ? NF_DROP : NF_ACCEPT;
		atomic64_add(packet->count, &entry->stats->matched);
		break;
	}
unlock_policy:
	rcu_read_unlock();
	return verdict;
}

/* Called after unregistering the Netlink family and release notifier. */
void ads_policy_release_owners(void)
{
	release_owner(&policy_owner);
	release_owner(&automatic_owner);
}

/* No command or packet readers remain. Drain retired snapshots before exit. */
void ads_policy_destroy(void)
{
	struct ads_rule *rule, *next;
	struct ads_policy_snapshot *snapshot;

	snapshot = rcu_access_pointer(active_policy);
	if (snapshot)
		free_policy(&snapshot->rcu);
	rcu_barrier();

	list_for_each_entry_safe(rule, next, &policy_list, list) {
		list_del(&rule->list);
		free_rule(rule);
	}
}
