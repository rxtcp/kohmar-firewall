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
#include <linux/kernel.h>
#include <linux/kthread.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/netdevice.h>
#include <linux/netdevice.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netlink.h>
#include <linux/proc_fs.h>
#include <linux/rbtree.h>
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

#if DEBUG
#define log(S)                                                                 \
  if (isLogging) {                                                             \
    printk("[ads_drv] %s\n", S);                                               \
  }
#else
#define log(S) ;
#endif



struct machdr {
  unsigned char dst[6], src[6];
  char type[2]; /* mac type */
};


struct net_device *dev;

atomic_t got_p;
atomic_t tracked_connections;
int max_tracked_connections = 100000;
atomic_t filtered_packets;

int max_filter_rules = 200;
int filter_classes_count = 0;
int filter_types_count = 0;
int min_packet_size = 0;

char **filter_classes;
char **filter_types;

short drop;
short isLogging = 1;
short isFiltering = 0;
short isMultiFiltering = 0;

short isResender = 0;
short isSniffer = 0;

char ifdev[IFNAMSIZ];

long buf_size = 3 * 1024 * 1024;
long resender_buf_size = 3 * 1024 * 1024;

static bool run_pause = true;

static struct RuleListItem policy_list;
static DEFINE_MUTEX(policy_updates);
static DEFINE_SPINLOCK(policy_lock);
static DEFINE_MUTEX(sniffer_config_lock);
static u32 policy_generation[2] = { 1, 1 };

// the structure used to register the function
static struct nf_hook_ops hooks[2];
static unsigned int hook_count;
static int target_hook = -1; /* local input and output by default */
static int hook_priority = NF_IP_PRI_FIRST;
module_param_named(active_priority, hooks[0].priority, int, 0444);

//============Our includes ===========
#include "../Common/structs.h"
#include "debug_utils.h"
#include "mmap_utils.h"
#include "nf_hook.h"
#include "proc_fs.h"

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("linux-ai-firewall");
MODULE_AUTHOR("sergey_staroletov, roman_chudov");

//=============FUNCTIONS================================

void free_memory(void) {
  int f;
  log("free mem");

  for (f = 0; f < filter_classes_count; f++)
    kfree(filter_classes[f]);
  if (filter_classes)
    kfree(filter_classes);

  filter_classes = NULL;

  for (f = 0; f < filter_types_count; f++)
    kfree(filter_types[f]);
  if (filter_types)
    kfree(filter_types);
  filter_types = NULL;

  filter_classes_count = 0;
  filter_types_count = 0;
}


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

static int init_run_sniffer(void);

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
  length = strcspn(user_data, "\r\n");
  user_data[length] = 0;
  argument = length > 3 ? user_data + 3 : "";
  mutex_lock(&sniffer_config_lock);
  if (!strcmp(user_data, "sniffer")) {
    if (!isSniffer)
      ret = init_run_sniffer();
    goto out;
  }

  // setup parameters
  if (!strcmp(user_data, "drop_packets")) {
    WRITE_ONCE(drop, 1);
    log("enabled packets drop");
  } else if (!strcmp(user_data, "pass_packets")) {
    WRITE_ONCE(drop, 0);
    log("disabled packets drop");
  }

  if (!strcmp(user_data, "logging")) {
    isLogging = 1;
  }

  if (!strcmp(user_data, "nologging")) {
    isLogging = 0;
  }

  //some commands known to the userspace starter app

  if (user_data[0] == 'i' && user_data[1] == 'f') {
    if (isSniffer)
      ret = -EBUSY;
    else if (!*argument || strscpy(ifdev, argument, sizeof(ifdev)) < 0)
      ret = -EINVAL;
  }

  // enable mime filtering?
  if (user_data[0] == 'm' && user_data[1] == 'f') {
    if (*argument == '1') {
      isFiltering = 1;
      log("packet filtering with mime enabled");
    } else {
      isFiltering = 0;
      log("packet filtering with mime disabled");
    }
  }

  if (user_data[0] == 'm' && user_data[1] == 'g') {
    if (*argument == '1') {
      isMultiFiltering = 1;
      log("multi connection filtering with mime enabled");
    } else {
      isMultiFiltering = 0;
      log("multi connection filtering with mime disabled");
    }
  }

  if (user_data[0] == 'p' && user_data[1] == 'r') {
    ret = select_setting(argument, hook_priorities, ARRAY_SIZE(hook_priorities), &hook_priority);
  }

  if (user_data[0] == 't' && user_data[1] == 't') {
    ret = select_setting(argument, hook_targets, ARRAY_SIZE(hook_targets), &target_hook);
  }

  if (user_data[0] == 'm' && user_data[1] == 's') {
    int size;
    ret = kstrtoint(argument, 10, &size);
    if (!ret && size >= 0)
      WRITE_ONCE(min_packet_size, size);
    else
      ret = -EINVAL;
  }

  if (user_data[0] == 'b' && user_data[1] == 'f') {
    // set buffer size
    long size;
    ret = kstrtol(argument, 10, &size);
    if (!ret && size >= 4096 && size <= INT_MAX && !isSniffer)
      buf_size = size;
    else
      ret = -EINVAL;
  }

  if (user_data[0] == 'c' && user_data[1] == 'c') {
    if (filter_classes_count < max_filter_rules) {
      char *copy = kstrdup(argument, GFP_KERNEL);
      if (copy)
        filter_classes[filter_classes_count++] = copy;
      else
        ret = -ENOMEM;
    } else {
      ret = -ENOSPC;
    }
  }

  if (user_data[0] == 'c' && user_data[1] == 't') {
    if (filter_types_count < max_filter_rules) {
      char *copy = kstrdup(argument, GFP_KERNEL);
      if (copy)
        filter_types[filter_types_count++] = copy;
      else
        ret = -ENOMEM;
    } else {
      ret = -ENOSPC;
    }
  }

out:
  mutex_unlock(&sniffer_config_lock);
  return ret < 0 ? ret : count;
}

static int init_run_sniffer(void)
{
  struct net_device *device;
  int ret;

  device = dev_get_by_name(&init_net, ifdev);
  if (!device)
    return -ENODEV;
  dev_put(device);

  mmap_rx = kzalloc(sizeof(*mmap_rx), GFP_KERNEL);
  if (!mmap_rx)
    return -ENOMEM;
  ret = init_mmap_all(buf_size, "ads_sniff_mmap", mmap_rx, &packet_mmap_ops_rx,
                      &mmap_fops_rx);
  if (ret) {
    kfree(mmap_rx);
    mmap_rx = NULL;
    return ret;
  }

  atomic_set(&got_p, 0);
  atomic_set(&tracked_connections, 0);
  atomic_set(&filtered_packets, 0);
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

  isSniffer = 1;
  return 0;

disable_defrag:
  synchronize_net();
  nf_defrag_ipv4_disable(&init_net);
clear_mmap:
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

/* The caller serializes policy commands and snapshots with policy_updates.
 * Packet hooks use policy_lock to protect each traversal from mutations.
 */
static bool change_rule(const struct Command *command)
{
  struct RuleListItem *rule, *existing = NULL;
  struct list_head *position = &policy_list.list;
  const bool matching_delete = command->action == DELETE_MATCHING_RULE_COMMAND;

  if (command->id_rule == 0 ||
      (command->action != DELETE_RULE_COMMAND && !valid_rule(command)))
    return false;

  list_for_each_entry(rule, &policy_list.list, list) {
    /* Saved rules keep creation order across reloads. Automatic rules follow them. */
    if (position == &policy_list.list && command->id_rule > 0 &&
        (rule->id_rule < 0 || rule->id_rule > command->id_rule))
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
    rule = kmalloc(sizeof(*rule), GFP_KERNEL);
    if (!rule)
      return false;
    set_rule(rule, command);
    spin_lock_bh(&policy_lock);
    list_add_tail(&rule->list, position);
    spin_unlock_bh(&policy_lock);
    advance_generation(command->id_rule);
    return true;
  case UPDATE_RULE_COMMAND:
    if (!existing)
      return false;
    if (rule_matches(existing, command))
      return true;
    spin_lock_bh(&policy_lock);
    set_rule(existing, command);
    spin_unlock_bh(&policy_lock);
    advance_generation(command->id_rule);
    return true;
  case DELETE_MATCHING_RULE_COMMAND:
    if (existing && !rule_matches(existing, command))
      return true;
    fallthrough;
  case DELETE_RULE_COMMAND:
    if (existing) {
      spin_lock_bh(&policy_lock);
      list_del(&existing->list);
      spin_unlock_bh(&policy_lock);
      kfree(existing);
      advance_generation(command->id_rule);
    }
    return true;
  default:
    return false;
  }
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

static struct DynamicRuleFromKernel wire_rule(const struct RuleListItem *rule)
{
  return (struct DynamicRuleFromKernel) {
    .id_rule = rule->id_rule, .in_out = rule->in_out,
    .src_ip = rule->src_ip, .src_port = rule->src_port,
    .dest_ip = rule->dest_ip, .dest_port = rule->dest_port,
    .proto = rule->proto, .action = rule->action, .address_flags = rule->address_flags,
  };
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
      page->rules[page->count++] = wire_rule(rule);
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
  const struct Command *command;
  u8 success = 0;

  if (!info->attrs[ADS_GENL_ATTR_COMMAND] || info->genlhdr->version != ADS_GENL_VERSION)
    return -EINVAL;

  command = nla_data(info->attrs[ADS_GENL_ATTR_COMMAND]);
  if (command->action == GET_DYNAMIC_RULES_COMMAND || command->action == GET_SAVED_RULES_COMMAND) {
    if (command->action == GET_SAVED_RULES_COMMAND && !can_manage)
      return -EPERM;
    return send_rule_page(info, command);
  }
  if (command->action == GET_RULE_COMMAND) {
    if (command->id_rule >= 0 && !can_manage)
      return -EPERM;
    return lookup_rule(info, command->id_rule);
  }
  if (can_manage) {
    mutex_lock(&policy_updates);
    switch (command->action) {
    case ADD_RULE_COMMAND:
    case UPDATE_RULE_COMMAND:
    case DELETE_RULE_COMMAND:
    case DELETE_MATCHING_RULE_COMMAND:
      success = change_rule(command);
      break;
    case START_COMMAND:
    case PAUSE_COMMAND:
      WRITE_ONCE(run_pause, command->action == START_COMMAND);
      success = 1;
      break;
    }
    mutex_unlock(&policy_updates);
  }
  return reply(info, &success, sizeof(success));
}

static const struct nla_policy ads_policy[ADS_GENL_ATTR_COMMAND + 1] = {
  [ADS_GENL_ATTR_COMMAND] = NLA_POLICY_EXACT_LEN(sizeof(struct Command)),
};

static const struct genl_ops ads_ops[] = {
  { .cmd = ADS_GENL_REQUEST, .doit = ads_request },
};

static struct genl_family ads_family = {
  .name = ADS_GENL_NAME,
  .version = ADS_GENL_VERSION,
  .maxattr = ADS_GENL_ATTR_COMMAND,
  .policy = ads_policy,
  .module = THIS_MODULE,
  .ops = ads_ops,
  .n_ops = ARRAY_SIZE(ads_ops),
};

static int __init ads_init(void)
{
  int ret;

  INIT_LIST_HEAD(&policy_list.list);
  filter_classes = kcalloc(max_filter_rules, sizeof(*filter_classes), GFP_KERNEL);
  filter_types = kcalloc(max_filter_rules, sizeof(*filter_types), GFP_KERNEL);
  if (!filter_classes || !filter_types) {
    ret = -ENOMEM;
    goto free_filters;
  }

  ret = genl_register_family(&ads_family);
  if (ret)
    goto free_filters;
  ret = register_chrdev(232, "ads_sniffer", &dev_fops);
  if (ret < 0) {
    genl_unregister_family(&ads_family);
    goto free_filters;
  }

  init_procfs();
  return 0;

free_filters:
  free_memory();
  return ret;
}

static void __exit ads_exit(void)
{
  struct RuleListItem *rule, *next;

  remove_proc();
  unregister_chrdev(232, "ads_sniffer");
  genl_unregister_family(&ads_family);
  if (isSniffer) {
    nf_unregister_net_hooks(&init_net, hooks, hook_count);
    synchronize_net();
    nf_defrag_ipv4_disable(&init_net);
    mmap_clear_all(mmap_rx);
  }

  list_for_each_entry_safe(rule, next, &policy_list.list, list) {
    list_del(&rule->list);
    kfree(rule);
  }
  free_memory();
}

module_init(ads_init);
module_exit(ads_exit);

int hex_to_int(char c) {
  int first = c / 16 - 3;
  int second = c % 16;
  int result = first * 10 + second;
  if (result > 9)
    result--;
  return result;
}

int hex_to_ascii(char c, char d) {
  int high = hex_to_int(c) * 16;
  int low = hex_to_int(d);
  return high + low;
}

#endif // KERNEL_NETFILTER
