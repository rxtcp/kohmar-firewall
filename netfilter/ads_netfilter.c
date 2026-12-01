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
#include <net/sock.h>

#if DEBUG
#define log(S)                                                                 \
  if (isLogging) {                                                             \
    printk("[ads_drv] %s\n", S);                                               \
  }
#else
#define log(S) ;
#endif



/* Own family for netlink socket */
#define NETLINK_USER 31

/* To send true/false */
#define MSG_SIZE_BOOL sizeof(bool)
#define MSG_SIZE_INT sizeof(int)
#define MSG_SIZE_DYN_RULE sizeof(struct DynamicRuleFromKernel)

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

char ifdev[20];

long buf_size = 3 * 1024 * 1024;
long resender_buf_size = 3 * 1024 * 1024;

struct sock *netlink_sock;
static bool run_pause = true;

static struct RuleListItem policy_list;
static DEFINE_MUTEX(policy_updates);
static DEFINE_SPINLOCK(policy_lock);
static DEFINE_MUTEX(sniffer_config_lock);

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
  int ret;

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
  ret = nf_register_net_hooks(&init_net, hooks, hook_count);
  if (ret)
    goto clear_mmap;

  isSniffer = 1;
  return 0;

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
         command->proto <= 3 && command->verdict <= 1;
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
}

static bool rule_matches(const struct RuleListItem *rule,
                         const struct Command *command)
{
  return rule->in_out == command->in_out && rule->src_ip == command->src_ip &&
         rule->dest_ip == command->dest_ip && rule->src_port == command->port_src &&
         rule->dest_port == command->port_dest && rule->proto == command->proto &&
         rule->action == command->verdict;
}

/* The caller serializes policy commands and snapshots with policy_updates.
 * Packet hooks use policy_lock to protect each traversal from mutations.
 */
static bool change_rule(const struct Command *command)
{
  struct RuleListItem *rule, *existing = NULL;
  struct list_head *position = &policy_list.list;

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
    else if (command->action != DELETE_RULE_COMMAND && rule_matches(rule, command))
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
    return true;
  case UPDATE_RULE_COMMAND:
    if (!existing)
      return false;
    spin_lock_bh(&policy_lock);
    set_rule(existing, command);
    spin_unlock_bh(&policy_lock);
    return true;
  case DELETE_RULE_COMMAND:
    if (existing) {
      spin_lock_bh(&policy_lock);
      list_del(&existing->list);
      spin_unlock_bh(&policy_lock);
      kfree(existing);
    }
    return true;
  default:
    return false;
  }
}

static int reply(u32 portid, u32 sequence, const void *payload, size_t length)
{
  struct sk_buff *skb = nlmsg_new(length, GFP_KERNEL);
  struct nlmsghdr *header;

  if (!skb)
    return -ENOMEM;
  header = nlmsg_put(skb, 0, sequence, NLMSG_DONE, length, 0);
  if (!header) {
    kfree_skb(skb);
    return -EMSGSIZE;
  }
  memcpy(nlmsg_data(header), payload, length);
  return nlmsg_unicast(netlink_sock, skb, portid);
}

static void send_rules(u32 portid, u32 sequence, bool dynamic)
{
  const struct RuleListItem *rule;

  int count = 0;
  list_for_each_entry(rule, &policy_list.list, list)
    if ((rule->id_rule < 0) == dynamic)
      ++count;
  if (reply(portid, sequence, &count, sizeof(count)) < 0)
    return;
  list_for_each_entry(rule, &policy_list.list, list) {
    const struct DynamicRuleFromKernel result = {
      .id_rule = rule->id_rule,
      .in_out = rule->in_out,
      .src_ip = rule->src_ip,
      .src_port = rule->src_port,
      .dest_ip = rule->dest_ip,
      .dest_port = rule->dest_port,
      .proto = rule->proto,
      .action = rule->action,
    };

    if ((rule->id_rule < 0) == dynamic && reply(portid, sequence, &result, sizeof(result)) < 0)
      break;
  }
}

static void netlink_Read_Msg(struct sk_buff *skb)
{
  const struct nlmsghdr *header = nlmsg_hdr(skb);
  const u32 portid = NETLINK_CB(skb).portid;
  struct Command command;
  u8 success = 0;

  if (!nlmsg_ok(header, skb->len))
    return;
  if (header->nlmsg_type != NLMSG_MIN_TYPE ||
      !(header->nlmsg_flags & NLM_F_REQUEST) ||
      nlmsg_len(header) != sizeof(command) ||
      header->nlmsg_len != skb->len) {
    reply(portid, header->nlmsg_seq, &success, sizeof(success));
    return;
  }

  memcpy(&command, nlmsg_data(header), sizeof(command));
  if (command.action == GET_DYNAMIC_RULES_COMMAND ||
      (command.action == GET_SAVED_RULES_COMMAND && netlink_capable(skb, CAP_NET_ADMIN))) {
    mutex_lock(&policy_updates);
    send_rules(portid, header->nlmsg_seq, command.action == GET_DYNAMIC_RULES_COMMAND);
    mutex_unlock(&policy_updates);
    return;
  }

  if (netlink_capable(skb, CAP_NET_ADMIN)) {
    mutex_lock(&policy_updates);
    switch (command.action) {
    case ADD_RULE_COMMAND:
    case UPDATE_RULE_COMMAND:
    case DELETE_RULE_COMMAND:
      success = change_rule(&command);
      break;
    case START_COMMAND:
    case PAUSE_COMMAND:
      WRITE_ONCE(run_pause, command.action == START_COMMAND);
      success = 1;
      break;
    }
    mutex_unlock(&policy_updates);
  }
  reply(portid, header->nlmsg_seq, &success, sizeof(success));
}

/* Initialization routine */

static int __init ads_init(void)
{
  struct netlink_kernel_cfg cfg = { .input = netlink_Read_Msg };
  int ret;

  INIT_LIST_HEAD(&policy_list.list);
  filter_classes = kcalloc(max_filter_rules, sizeof(*filter_classes), GFP_KERNEL);
  filter_types = kcalloc(max_filter_rules, sizeof(*filter_types), GFP_KERNEL);
  if (!filter_classes || !filter_types) {
    ret = -ENOMEM;
    goto free_filters;
  }

  netlink_sock = netlink_kernel_create(&init_net, NETLINK_USERSOCK, &cfg);
  if (!netlink_sock) {
    ret = -ENOMEM;
    goto free_filters;
  }
  ret = register_chrdev(232, "ads_sniffer", &dev_fops);
  if (ret < 0) {
    netlink_kernel_release(netlink_sock);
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
  netlink_kernel_release(netlink_sock);
  if (isSniffer) {
    nf_unregister_net_hooks(&init_net, hooks, hook_count);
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
