/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Staroletov, Chudov
 */

#ifndef KERNEL_NETFILTER
#define KERNEL_NETFILTER

#include "../config.h"

#include <linux/capability.h>
#include <linux/cdev.h>
#include <linux/mutex.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/jhash.h>
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/kthread.h>
#include <linux/miscdevice.h>
#include <linux/rtnetlink.h>
#include <linux/module.h>
#include <linux/netdevice.h>
#include <linux/netdevice.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netlink.h>
#include <linux/proc_fs.h>
#include <linux/rbtree.h>
#include <linux/rcupdate.h>
#include <linux/refcount.h>
#include <linux/sched.h>
#include <linux/skbuff.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/version.h>
#include <linux/vmalloc.h>
//#include <asm/current.h>
//#include <asm/segment.h>
//#include <asm/uaccess.h>
#include <asm/atomic.h>
#include <net/ip.h>
#include <net/genetlink.h>
#include <net/netfilter/ipv4/nf_defrag_ipv4.h>
#include <net/sock.h>

#include "../Common/structs.h"

#if DEBUG
#define log(S)                                                                 \
  if (isLogging) {                                                             \
    printk("[ads_drv] %s\n", S);                                               \
  }
#else
#define log(S) ;
#endif



static atomic64_t got_p;
static atomic64_t filtered_packets;
static atomic64_t unclassified_drops;

static int min_packet_size;
static bool drop;
static bool isLogging = true;
static bool isSniffer;
static int active_ifindex;
static int setup_major;

char ifdev[IFNAMSIZ];

long buf_size = 3 * 1024 * 1024;
long resender_buf_size = 3 * 1024 * 1024;

static bool run_pause = true;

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

static struct RuleListItem policy_list;
static struct ads_policy_snapshot __rcu *active_policy;
static DEFINE_MUTEX(policy_updates);
static DEFINE_MUTEX(sniffer_config_lock);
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
  *owner = (struct ads_policy_owner){};
}

// the structure used to register the function
static struct nf_hook_ops hooks[2];
static unsigned int hook_count;
static int target_hook = -1; /* local input and output by default */
static int hook_priority = NF_IP_PRI_FIRST;
module_param_named(active_priority, hooks[0].priority, int, 0444);
module_param_named(active_output_priority, hooks[1].priority, int, 0444);

//============Our includes ===========
#include "debug_utils.h"
#include "mmap_utils.h"
#include "nf_hook.h"
#include "proc_fs.h"

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("linux-ai-firewall");
MODULE_AUTHOR("sergey_staroletov, roman_chudov");

//=============FUNCTIONS================================

struct named_setting {
  const char *name;
  int value;
};

static const struct named_setting hook_targets[] = {
  {"local_both", -1},
  {"pre_routing", NF_INET_PRE_ROUTING}, {"local_in", NF_INET_LOCAL_IN},
  {"forward", NF_INET_FORWARD}, {"local_out", NF_INET_LOCAL_OUT},
  {"post_routing", NF_INET_POST_ROUTING},
};

static const struct named_setting hook_priorities[] = {
  {"first", NF_IP_PRI_FIRST},
  {"conntrack_defrag", NF_IP_PRI_CONNTRACK_DEFRAG},
  {"raw", NF_IP_PRI_RAW},
  {"selinux_first", NF_IP_PRI_SELINUX_FIRST},
  {"conntrack", NF_IP_PRI_CONNTRACK},
  {"mangle", NF_IP_PRI_MANGLE},
  {"nat_dst", NF_IP_PRI_NAT_DST},
  {"filter", NF_IP_PRI_FILTER},
  {"security", NF_IP_PRI_SECURITY},
  {"nat_src", NF_IP_PRI_NAT_SRC},
  {"selinux_last", NF_IP_PRI_SELINUX_LAST},
  {"conntrack_confirm", NF_IP_PRI_CONNTRACK_CONFIRM},
  {"last", NF_IP_PRI_LAST},
};

static int select_setting(const char *text, const struct named_setting *settings,
                          size_t count, int *result)
{
  size_t i;
  if (isSniffer)
    return -EBUSY;
  for (i = 0; i < count; ++i) {
    if (!strcmp(text, settings[i].name)) {
      *result = settings[i].value;
      return 0;
    }
  }
  return -EINVAL;
}

static int init_run_sniffer(bool capture);

int sniffer_dev_open(struct inode *inode, struct file *filep);
int sniffer_dev_release(struct inode *inode, struct file *filep);
ssize_t sniffer_dev_read(struct file *filep, char *buff, size_t count,
                         loff_t *offp);
ssize_t sniffer_dev_write(struct file *filep, const char *buff, size_t count,
                          loff_t *offp);

struct file_operations dev_fops = {
  open : sniffer_dev_open,
  read : sniffer_dev_read,
  write : sniffer_dev_write,
  release : sniffer_dev_release,
  .owner = THIS_MODULE,
};

int sniffer_dev_open(struct inode *inode, struct file *filep) { return 0; }
int sniffer_dev_release(struct inode *inode, struct file *filep) { return 0; }
ssize_t sniffer_dev_read(struct file *filep, char *buff, size_t count,
                         loff_t *offp) { return 0; }

/*
 * Handles parameters passing: user echo ... >/dev/ads_sniffer
 */
ssize_t sniffer_dev_write(struct file *filep, const char *buff, size_t count,
                          loff_t *offp) {
  char user_data[80] = {};
  char *argument;
  size_t length;
  int ret = 0;

  if (!capable(CAP_NET_ADMIN))
    return -EPERM;
  if (count == 0)
    return 0;
  if (count >= sizeof(user_data))
    return -EINVAL;
  if (copy_from_user(user_data, buff, count))
    return -EFAULT;

  user_data[count] = 0;
  if (memchr(user_data, '\0', count))
    return -EINVAL;
  length = strcspn(user_data, "\r\n");
  if (strspn(user_data + length, "\r\n") != count - length)
    return -EINVAL;
  user_data[length] = 0;
  argument = length > 3 ? user_data + 3 : "";
  mutex_lock(&sniffer_config_lock);
  if (!strcmp(user_data, "sniffer") || !strcmp(user_data, "filter")) {
    if (isSniffer)
      ret = -EBUSY;
    else if (READ_ONCE(drop) && !READ_ONCE(policy_ready))
      ret = -ENODATA;
    else
      ret = init_run_sniffer(!strcmp(user_data, "sniffer"));
  } else if (!strcmp(user_data, "drop_packets")) {
    if (isSniffer && !READ_ONCE(policy_ready))
      ret = -ENODATA;
    else {
      WRITE_ONCE(drop, true);
      log("enabled packets drop");
    }
  } else if (!strcmp(user_data, "pass_packets")) {
    WRITE_ONCE(drop, false);
    log("disabled packets drop");
  } else if (!strcmp(user_data, "logging")) {
    isLogging = true;
  } else if (!strcmp(user_data, "nologging")) {
    isLogging = false;
  } else if (!strncmp(user_data, "if ", 3)) {
    if (isSniffer)
      ret = -EBUSY;
    else if (!*argument || strlen(argument) >= sizeof(ifdev))
      ret = -EINVAL;
    else
      strscpy(ifdev, argument, sizeof(ifdev));
  } else if (!strncmp(user_data, "pr ", 3)) {
    ret = isSniffer ? -EBUSY :
      select_setting(argument, hook_priorities, ARRAY_SIZE(hook_priorities), &hook_priority);
  } else if (!strncmp(user_data, "tt ", 3)) {
    ret = isSniffer ? -EBUSY :
      select_setting(argument, hook_targets, ARRAY_SIZE(hook_targets), &target_hook);
  } else if (!strncmp(user_data, "ms ", 3)) {
    int size;
    ret = kstrtoint(argument, 10, &size);
    if (!ret && size >= 0)
      WRITE_ONCE(min_packet_size, size);
    else
      ret = -EINVAL;
  } else if (!strncmp(user_data, "bf ", 3)) {
    long size;
    ret = kstrtol(argument, 10, &size);
    if (!ret && size >= 2 * ADS_FRAME_BYTES && size <= ADS_MAX_RING_BYTES && !isSniffer)
      buf_size = size;
    else
      ret = -EINVAL;
  } else if (!strcmp(user_data, "mf 0") || !strcmp(user_data, "mg 0")) {
    /* Older controllers explicitly disabled the retired MIME filters. */
    ret = 0;
  } else {
    ret = -EINVAL;
  }

  mutex_unlock(&sniffer_config_lock);
  return ret < 0 ? ret : count;
}

static int init_run_sniffer(bool capture)
{
  const struct net_device *device;
  int ret;

  rtnl_lock();
  device = __dev_get_by_name(&init_net, ifdev);
  if (device)
    WRITE_ONCE(active_ifindex, device->ifindex);
  rtnl_unlock();
  if (!device)
    return -ENODEV;

  if (capture) {
    mmap_rx = kzalloc(sizeof(*mmap_rx), GFP_KERNEL);
    if (!mmap_rx)
      return -ENOMEM;
    ret = init_mmap_all(buf_size, mmap_rx, &packet_mmap_ops_rx);
    if (ret) {
      kfree(mmap_rx);
      mmap_rx = NULL;
      return ret;
    }
  }

  atomic64_set(&got_p, 0);
  atomic64_set(&filtered_packets, 0);
  atomic64_set(&unclassified_drops, 0);
  hook_count = target_hook < 0 ? 2 : 1;
  hooks[0].pf = NFPROTO_IPV4;
  hooks[0].hook = capture_hook;
  hooks[0].priority = hook_priority;
  hooks[0].hooknum = target_hook < 0 ? NF_INET_LOCAL_IN : target_hook;
  if (hook_count == 2) {
    hooks[1] = hooks[0];
    hooks[1].hooknum = NF_INET_LOCAL_OUT;
  }

  ret = nf_defrag_ipv4_enable(&init_net);
  if (ret)
    goto clear_mmap;
  /* At these hooks the reassembler runs at NF_IP_PRI_CONNTRACK_DEFRAG. */
  if (hooks[0].hooknum == NF_INET_PRE_ROUTING || hooks[0].hooknum == NF_INET_LOCAL_OUT)
    hooks[0].priority = max(hook_priority, NF_IP_PRI_CONNTRACK_DEFRAG + 1);
  if (hook_count == 2)
    hooks[1].priority = max(hook_priority, NF_IP_PRI_CONNTRACK_DEFRAG + 1);
  ret = nf_register_net_hooks(&init_net, hooks, hook_count);
  if (ret)
    goto disable_defrag;

  if (capture) {
    ret = register_capture_device(mmap_rx);
    if (ret)
      goto unregister_hooks;
  }
  WRITE_ONCE(isSniffer, true);
  return 0;

unregister_hooks:
  nf_unregister_net_hooks(&init_net, hooks, hook_count);
disable_defrag:
  synchronize_net();
  nf_defrag_ipv4_disable(&init_net);
clear_mmap:
  if (mmap_rx)
    mmap_clear_all(mmap_rx);
  mmap_rx = NULL;
  return ret;
}

static bool valid_rule(const struct Command *command)
{
  return (command->in_out == 1 || command->in_out == 2) &&
         command->port_src >= -1 && command->port_src <= 65535 &&
         command->port_dest >= -1 && command->port_dest <= 65535 &&
         command->proto <= 3 && command->verdict <= 1 &&
         (command->proto != 3 || (command->port_src == -1 && command->port_dest == -1)) &&
         !(command->address_flags & ~(ADS_RULE_ANY_SOURCE | ADS_RULE_ANY_DESTINATION)) &&
         (!(command->address_flags & ADS_RULE_ANY_SOURCE) || !command->src_ip) &&
         (!(command->address_flags & ADS_RULE_ANY_DESTINATION) || !command->dest_ip);
}

static void set_rule(struct RuleListItem *rule, const struct Command *command)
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

static bool rule_matches(const struct RuleListItem *rule,
                         const struct Command *command)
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

static struct DynamicRuleFromKernel wire_rule(const struct RuleListItem *rule)
{
  return (struct DynamicRuleFromKernel) {
    .id_rule = rule->id_rule, .in_out = rule->in_out,
    .src_ip = rule->src_ip, .src_port = rule->src_port,
    .dest_ip = rule->dest_ip, .dest_port = rule->dest_port,
    .proto = rule->proto, .action = rule->action, .address_flags = rule->address_flags,
  };
}

static struct ads_policy_snapshot *allocate_policy(unsigned int count)
{
  return kvzalloc(struct_size((struct ads_policy_snapshot *)NULL, entries, count), GFP_KERNEL);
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

static void free_rule(struct RuleListItem *rule)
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
  const struct RuleListItem *rule;

  snapshot->ready = policy_ready;
  snapshot->automatic_epoch = automatic_epoch;
  list_for_each_entry(rule, &policy_list.list, list) {
    refcount_inc(&rule->stats->refs);
    snapshot->entries[snapshot->count++] = (struct ads_policy_entry) {
      .rule = wire_rule(rule), .expires = rule->expires, .stats = rule->stats,
    };
  }
  retired = rcu_replace_pointer(active_policy, snapshot, lockdep_is_held(&policy_updates));
  if (retired)
    call_rcu(&retired->rcu, free_policy);
}

static bool change_rule(const struct Command *command, struct sock *sender, u32 port)
{
  struct RuleListItem *rule, *existing = NULL;
  struct ads_policy_snapshot *snapshot;
  struct list_head *position = &policy_list.list;
  const bool matching_delete = command->action == DELETE_MATCHING_RULE_COMMAND;
  const unsigned int count = saved_rule_count + automatic_rule_count;

  if (command->id_rule == 0 ||
      (command->action != DELETE_RULE_COMMAND && !valid_rule(command)))
    return false;
  if (command->id_rule > 0 && policy_owner.socket)
    return false;
  if (command->id_rule < 0 && !owner_permits(&automatic_owner, sender))
    return false;

  list_for_each_entry(rule, &policy_list.list, list) {
    /* An ordered snapshot can contain priorities independent of the IDs. */
    if (position == &policy_list.list && command->id_rule > 0 &&
        (rule->id_rule < 0 || (!ordered_snapshot && rule->id_rule > command->id_rule)))
      position = &rule->list;
    if (rule->id_rule == command->id_rule)
      existing = rule;
    else if (command->action != DELETE_RULE_COMMAND && !matching_delete && rule_matches(rule, command))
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
  struct RuleListItem *rule, *next;

  list_for_each_entry_safe(rule, next, &policy_list.list, list) {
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
  struct RuleListItem *rule, *next;

  release_owner(&automatic_owner);
  WRITE_ONCE(automatic_epoch, automatic_epoch + 1);
  list_for_each_entry_safe(rule, next, &policy_list.list, list) {
    if (rule->id_rule < 0) {
      list_del(&rule->list);
      free_rule(rule);
    }
  }
  automatic_rule_count = 0;
  advance_generation(-1);
}

static bool replace_saved_rules(const struct nlattr *attribute, struct sock *sender, u32 port)
{
  struct RuleListItem *rule, *next, *installed;
  struct ads_policy_snapshot *snapshot;
  LIST_HEAD(replacement);
  LIST_HEAD(retired);
  const struct DynamicRuleFromKernel *entries;
  unsigned int count, i;
  bool accepted = false;

  if (!attribute || !owner_permits(&policy_owner, sender) ||
      nla_len(attribute) % sizeof(*entries))
    return false;
  count = nla_len(attribute) / sizeof(*entries);
  if (count > ADS_MAX_SAVED_RULES)
    return false;
  entries = nla_data(attribute);
  if (policy_ready && count == saved_rule_count) {
    i = 0;
    list_for_each_entry(rule, &policy_list.list, list) {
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
      .id_rule = entry->id_rule, .in_out = entry->in_out,
      .src_ip = entry->src_ip, .dest_ip = entry->dest_ip,
      .port_src = entry->src_port, .port_dest = entry->dest_port,
      .proto = entry->proto, .verdict = entry->action,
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
    list_for_each_entry(installed, &policy_list.list, list) {
      if (installed->id_rule == command.id_rule && rule_matches(installed, &command)) {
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
  list_for_each_entry_safe(rule, next, &policy_list.list, list) {
    if (rule->id_rule < 0)
      break;
    list_move_tail(&rule->list, &retired);
  }
  list_splice_init(&replacement, &policy_list.list);
  WRITE_ONCE(policy_ready, true);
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
  const bool dynamic = command->action == GET_DYNAMIC_RULES_COMMAND;
  const struct RuleListItem *rule;
  struct AdsRulePage *page;
  u32 offset = 0;
  size_t length;
  int ret;

  page = kzalloc(sizeof(*page), GFP_KERNEL);
  if (!page)
    return -ENOMEM;
  mutex_lock(&policy_updates);
  if (!command->list_generation || command->list_generation == policy_generation[dynamic]) {
    page->generation = policy_generation[dynamic];
    list_for_each_entry(rule, &policy_list.list, list) {
      if ((rule->id_rule < 0) != dynamic || offset++ < command->list_offset)
        continue;
      if (page->count == ADS_RULES_PER_PAGE) {
        page->next_offset = command->list_offset + page->count;
        break;
      }
      page->rules[page->count].rule = wire_rule(rule);
      {
        const u64 matched = atomic64_read(&rule->stats->matched);

        page->rules[page->count].matched_low = lower_32_bits(matched);
        page->rules[page->count].matched_high = upper_32_bits(matched);
      }
      page->count++;
    }
  }
  mutex_unlock(&policy_updates);

  length = offsetof(struct AdsRulePage, rules) + page->count * sizeof(page->rules[0]);
  ret = reply(info, page, length);
  kfree(page);
  return ret;
}

static int lookup_rule(struct genl_info *info, int id)
{
  const struct RuleListItem *rule;
  struct AdsRuleLookup result = {};

  mutex_lock(&policy_updates);
  list_for_each_entry(rule, &policy_list.list, list) {
    if (rule->id_rule == id) {
      result.found = 1;
      result.rule = wire_rule(rule);
      break;
    }
  }
  mutex_unlock(&policy_updates);
  return reply(info, &result, sizeof(result));
}

static int ads_request(struct sk_buff *skb, struct genl_info *info)
{
  const bool can_manage = netlink_capable(skb, CAP_NET_ADMIN);
  struct sock *sender = NETLINK_CB(skb).sk;
  const struct Command *command;
  u8 success = 0;

  if (!info->attrs[ADS_GENL_ATTR_COMMAND] || info->genlhdr->version != ADS_GENL_VERSION)
    return -EINVAL;
  if (!can_manage || !sender)
    return -EPERM;

  command = nla_data(info->attrs[ADS_GENL_ATTR_COMMAND]);
  mutex_lock(&policy_updates);
  expire_automatic_rules();
  mutex_unlock(&policy_updates);

  if (command->action == GET_DYNAMIC_RULES_COMMAND || command->action == GET_SAVED_RULES_COMMAND) {
    return send_rule_page(info, command);
  }
  if (command->action == GET_RULE_COMMAND)
    return lookup_rule(info, command->id_rule);
  if (command->action == GET_FIREWALL_STATE_COMMAND) {
    struct AdsFirewallState state;

    mutex_lock(&policy_updates);
    state.configured = READ_ONCE(drop);
    state.enabled = READ_ONCE(run_pause);
    state.policy_ready = policy_ready;
    state.owner_port = policy_owner.port;
    state.hooks_active = READ_ONCE(isSniffer) && READ_ONCE(active_ifindex);
    mutex_unlock(&policy_updates);
    return reply(info, &state, sizeof(state));
  }

  mutex_lock(&policy_updates);
  if (owner_permits(&policy_owner, sender)) {
    switch (command->action) {
    case REPLACE_SAVED_RULES_COMMAND:
      success = replace_saved_rules(info->attrs[ADS_GENL_ATTR_RULES], sender, info->snd_portid);
      break;
    case ADD_RULE_COMMAND:
    case UPDATE_RULE_COMMAND:
    case DELETE_RULE_COMMAND:
    case DELETE_MATCHING_RULE_COMMAND:
      success = change_rule(command, sender, info->snd_portid);
      break;
    case CLEAR_AUTOMATIC_RULES_COMMAND:
      if (owner_permits(&automatic_owner, sender)) {
        clear_automatic_rules();
        success = 1;
      }
      break;
    case START_COMMAND:
    case PAUSE_COMMAND:
      WRITE_ONCE(run_pause, command->action == START_COMMAND);
      success = 1;
      break;
    }
  }
  mutex_unlock(&policy_updates);
  return reply(info, &success, sizeof(success));
}

static const struct nla_policy ads_policy[ADS_GENL_ATTR_RULES + 1] = {
  [ADS_GENL_ATTR_COMMAND] = NLA_POLICY_EXACT_LEN(sizeof(struct Command)),
  [ADS_GENL_ATTR_RULES] = { .type = NLA_BINARY,
    .len = ADS_MAX_SAVED_RULES * sizeof(struct DynamicRuleFromKernel) },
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

static int interface_event(struct notifier_block *notifier, unsigned long event, void *information)
{
  const struct net_device *device = netdev_notifier_info_to_dev(information);

  if (event == NETDEV_UNREGISTER && dev_net(device) == &init_net &&
      device->ifindex == READ_ONCE(active_ifindex))
    WRITE_ONCE(active_ifindex, 0);
  return NOTIFY_DONE;
}

static struct notifier_block interface_notifier = { .notifier_call = interface_event };

static int policy_owner_event(struct notifier_block *notifier, unsigned long event, void *information)
{
  const struct netlink_notify *socket = information;
  if (event != NETLINK_URELEASE || socket->protocol != NETLINK_GENERIC || socket->net != &init_net)
    return NOTIFY_DONE;
  mutex_lock(&policy_updates);
  /* Release notifications can arrive after the numeric port is available
   * again. Verify that the socket holding the lease was actually closed.
   */
  if (policy_owner.socket && policy_owner.port == socket->portid &&
      sock_flag(policy_owner.socket, SOCK_DEAD))
    release_owner(&policy_owner);
  if (automatic_owner.socket && automatic_owner.port == socket->portid &&
      sock_flag(automatic_owner.socket, SOCK_DEAD))
    clear_automatic_rules();
  mutex_unlock(&policy_updates);
  return NOTIFY_DONE;
}

static struct notifier_block owner_notifier = { .notifier_call = policy_owner_event };

static int __init ads_init(void)
{
  int ret;

  INIT_LIST_HEAD(&policy_list.list);
  ret = register_netdevice_notifier(&interface_notifier);
  if (ret)
    return ret;
  ret = netlink_register_notifier(&owner_notifier);
  if (ret)
    goto unregister_notifier;
  ret = genl_register_family(&ads_family);
  if (ret)
    goto unregister_owner;
  ret = register_chrdev(0, "ads_sniffer", &dev_fops);
  if (ret < 0)
    goto unregister_family;
  setup_major = ret;
  ret = init_procfs();
  if (ret)
    goto unregister_device;
  return 0;

unregister_device:
  unregister_chrdev(setup_major, "ads_sniffer");
unregister_family:
  genl_unregister_family(&ads_family);
unregister_owner:
  netlink_unregister_notifier(&owner_notifier);
unregister_notifier:
  unregister_netdevice_notifier(&interface_notifier);
  return ret;
}

static void __exit ads_exit(void)
{
  struct RuleListItem *rule, *next;
  struct ads_policy_snapshot *snapshot;

  remove_proc();
  unregister_chrdev(setup_major, "ads_sniffer");
  genl_unregister_family(&ads_family);
  netlink_unregister_notifier(&owner_notifier);
  unregister_netdevice_notifier(&interface_notifier);
  release_owner(&policy_owner);
  release_owner(&automatic_owner);
  if (isSniffer) {
    nf_unregister_net_hooks(&init_net, hooks, hook_count);
    synchronize_net();
    nf_defrag_ipv4_disable(&init_net);
    if (mmap_rx)
      mmap_clear_all(mmap_rx);
  }
  snapshot = rcu_access_pointer(active_policy);
  if (snapshot)
    free_policy(&snapshot->rcu);
  rcu_barrier();

  list_for_each_entry_safe(rule, next, &policy_list.list, list) {
    list_del(&rule->list);
    free_rule(rule);
  }
}

module_init(ads_init);
module_exit(ads_exit);

#endif // KERNEL_NETFILTER
