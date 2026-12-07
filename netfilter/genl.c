/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Staroletov, Chudov
 */

#include <linux/capability.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <net/genetlink.h>
#include <net/sock.h>

#include "../KernelAbi/ads_abi.h"
#include "genl.h"
#include "policy.h"
#include "setup.h"

static struct genl_family ads_family;

static int reply(struct genl_info *info, const void *payload, size_t length)
{
	struct sk_buff *skb = genlmsg_new(nla_total_size(length), GFP_KERNEL);
	void *header;

	if (!skb)
		return -ENOMEM;
	header = genlmsg_put_reply(skb, info, &ads_family, 0, ADS_GENL_REQUEST);
	if (!header || nla_put(skb, ADS_GENL_ATTR_REPLY, length, payload)) {
		nlmsg_free(skb);
		return -EMSGSIZE;
	}
	genlmsg_end(skb, header);
	return genlmsg_reply(skb, info);
}

static int send_rule_page(struct genl_info *info, const struct Command *command)
{
	struct AdsRulePage *page;
	size_t length;
	int ret;

	page = kzalloc(sizeof(*page), GFP_KERNEL);
	if (!page)
		return -ENOMEM;
	ads_policy_read_page(command->action == GET_DYNAMIC_RULES_COMMAND, command->list_offset,
			     command->list_generation, page);
	length = offsetof(struct AdsRulePage, rules) + page->count * sizeof(page->rules[0]);
	ret = reply(info, page, length);
	kfree(page);
	return ret;
}

static int ads_request(struct sk_buff *skb, struct genl_info *info)
{
	const bool can_manage = netlink_capable(skb, CAP_NET_ADMIN);
	struct sock *sender = NETLINK_CB(skb).sk;
	const struct DynamicRuleFromKernel *rules = NULL;
	const struct Command *command;
	const struct nlattr *attribute;
	unsigned int count = 0;
	u8 success;

	if (!info->attrs[ADS_GENL_ATTR_COMMAND] || info->genlhdr->version != ADS_GENL_VERSION)
		return -EINVAL;
	if (!can_manage || !sender)
		return -EPERM;

	command = nla_data(info->attrs[ADS_GENL_ATTR_COMMAND]);
	ads_policy_expire();

	switch (command->action) {
	case GET_DYNAMIC_RULES_COMMAND:
	case GET_SAVED_RULES_COMMAND:
		return send_rule_page(info, command);
	case GET_RULE_COMMAND: {
		struct AdsRuleLookup result = {};

		ads_policy_lookup(command->id_rule, &result);
		return reply(info, &result, sizeof(result));
	}
	case GET_FIREWALL_STATE_COMMAND: {
		struct AdsFirewallState state;

		ads_policy_read_state(&state);
		state.hooks_active = ads_setup_hooks_active();
		return reply(info, &state, sizeof(state));
	}
	case REPLACE_SAVED_RULES_COMMAND:
		attribute = info->attrs[ADS_GENL_ATTR_RULES];
		if (attribute && !(nla_len(attribute) % sizeof(*rules))) {
			rules = nla_data(attribute);
			count = nla_len(attribute) / sizeof(*rules);
		}
		break;
	}

	success = ads_policy_apply(command, rules, count, sender, info->snd_portid);
	return reply(info, &success, sizeof(success));
}

static const struct nla_policy ads_policy[ADS_GENL_ATTR_RULES + 1] = {
	[ADS_GENL_ATTR_COMMAND] = NLA_POLICY_EXACT_LEN(sizeof(struct Command)),
	[ADS_GENL_ATTR_RULES] = {
		.type = NLA_BINARY,
		.len = ADS_MAX_SAVED_RULES * sizeof(struct DynamicRuleFromKernel),
	},
};

static const struct genl_ops ads_ops[] = {
	{ .cmd = ADS_GENL_REQUEST, .doit = ads_request },
};

static struct genl_family ads_family = {
	.name = ADS_GENL_NAME,
	.version = ADS_GENL_VERSION,
	.maxattr = ADS_GENL_ATTR_RULES,
	.policy = ads_policy,
	.module = THIS_MODULE,
	.ops = ads_ops,
	.n_ops = ARRAY_SIZE(ads_ops),
};

static int owner_event(struct notifier_block *notifier, unsigned long event, void *information)
{
	const struct netlink_notify *socket = information;

	if (event == NETLINK_URELEASE && socket->protocol == NETLINK_GENERIC &&
	    socket->net == &init_net)
		ads_policy_owner_closed(socket->portid);

	return NOTIFY_DONE;
}

static struct notifier_block owner_notifier = { .notifier_call = owner_event };

int ads_genl_register(void)
{
	int ret;

	ret = netlink_register_notifier(&owner_notifier);
	if (ret)
		return ret;
	ret = genl_register_family(&ads_family);
	if (ret)
		netlink_unregister_notifier(&owner_notifier);

	return ret;
}

void ads_genl_unregister(void)
{
	genl_unregister_family(&ads_family);
	netlink_unregister_notifier(&owner_notifier);
}
