/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Staroletov, Chudov
 */

#include <linux/capability.h>
#include <linux/fs.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/netdevice.h>
#include <linux/netfilter_ipv4.h>
#include <linux/uaccess.h>

#include "../Common/structs.h"
#include "../config.h"
#include "capture.h"
#include "hooks.h"
#include "policy.h"
#include "setup.h"

static DEFINE_MUTEX(sniffer_config_lock);
static char ifdev[IFNAMSIZ];
static int target_hook = -1; /* Local input and output by default. */
static int hook_priority = NF_IP_PRI_FIRST;
static long buf_size = 3 * 1024 * 1024;
static bool logging_enabled = true;
static bool sniffer_started;
static int setup_major;

struct named_setting {
	const char *name;
	int value;
};

static const struct named_setting hook_targets[] = {
	{ "local_both", -1 },
	{ "pre_routing", NF_INET_PRE_ROUTING },
	{ "local_in", NF_INET_LOCAL_IN },
	{ "forward", NF_INET_FORWARD },
	{ "local_out", NF_INET_LOCAL_OUT },
	{ "post_routing", NF_INET_POST_ROUTING },
};

static const struct named_setting hook_priorities[] = {
	{ "first", NF_IP_PRI_FIRST },
	{ "conntrack_defrag", NF_IP_PRI_CONNTRACK_DEFRAG },
	{ "raw", NF_IP_PRI_RAW },
	{ "selinux_first", NF_IP_PRI_SELINUX_FIRST },
	{ "conntrack", NF_IP_PRI_CONNTRACK },
	{ "mangle", NF_IP_PRI_MANGLE },
	{ "nat_dst", NF_IP_PRI_NAT_DST },
	{ "filter", NF_IP_PRI_FILTER },
	{ "security", NF_IP_PRI_SECURITY },
	{ "nat_src", NF_IP_PRI_NAT_SRC },
	{ "selinux_last", NF_IP_PRI_SELINUX_LAST },
	{ "conntrack_confirm", NF_IP_PRI_CONNTRACK_CONFIRM },
	{ "last", NF_IP_PRI_LAST },
};

static int select_setting(const char *text, const struct named_setting *settings, size_t count,
			  int *result)
{
	size_t i;

	for (i = 0; i < count; ++i) {
		if (!strcmp(text, settings[i].name)) {
			*result = settings[i].value;
			return 0;
		}
	}
	return -EINVAL;
}

static int start_sniffer(bool capture);

static void configure_filter(bool enabled)
{
	ads_policy_configure_filter(enabled);
#if DEBUG
	if (logging_enabled)
		printk(KERN_DEFAULT "[ads_drv] %s packets drop\n",
		       enabled ? "enabled" : "disabled");
#endif
}

static ssize_t sniffer_dev_write(struct file *filep, const char __user *buff, size_t count,
				 loff_t *offp);

static int sniffer_dev_open(struct inode *inode, struct file *filep)
{
	return 0;
}

static int sniffer_dev_release(struct inode *inode, struct file *filep)
{
	return 0;
}

static ssize_t sniffer_dev_read(struct file *filep, char __user *buff, size_t count, loff_t *offp)
{
	return 0;
}

static const struct file_operations dev_fops = {
	.open = sniffer_dev_open,
	.read = sniffer_dev_read,
	.write = sniffer_dev_write,
	.release = sniffer_dev_release,
	.owner = THIS_MODULE,
};

/*
 * Handles parameters passing: user echo ... >/dev/ads_sniffer
 */
static ssize_t sniffer_dev_write(struct file *filep, const char __user *buff, size_t count,
				 loff_t *offp)
{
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
		if (sniffer_started)
			ret = -EBUSY;
		else if (ads_policy_filter_configured() && !ads_policy_ready())
			ret = -ENODATA;
		else
			ret = start_sniffer(!strcmp(user_data, "sniffer"));
	} else if (!strcmp(user_data, "drop_packets")) {
		if (sniffer_started && !ads_policy_ready())
			ret = -ENODATA;
		else
			configure_filter(true);
	} else if (!strcmp(user_data, "pass_packets")) {
		configure_filter(false);
	} else if (!strcmp(user_data, "logging")) {
		logging_enabled = true;
	} else if (!strcmp(user_data, "nologging")) {
		logging_enabled = false;
	} else if (!strncmp(user_data, "if ", 3)) {
		if (sniffer_started)
			ret = -EBUSY;
		else if (!*argument || strlen(argument) >= sizeof(ifdev))
			ret = -EINVAL;
		else
			strscpy(ifdev, argument, sizeof(ifdev));
	} else if (!strncmp(user_data, "pr ", 3)) {
		ret = sniffer_started ? -EBUSY
				      : select_setting(argument, hook_priorities,
						       ARRAY_SIZE(hook_priorities), &hook_priority);
	} else if (!strncmp(user_data, "tt ", 3)) {
		ret = sniffer_started ? -EBUSY
				      : select_setting(argument, hook_targets,
						       ARRAY_SIZE(hook_targets), &target_hook);
	} else if (!strncmp(user_data, "ms ", 3)) {
		int size;

		ret = kstrtoint(argument, 10, &size);
		if (!ret && size >= 0)
			ads_hooks_set_min_packet_size(size);
		else
			ret = -EINVAL;
	} else if (!strncmp(user_data, "bf ", 3)) {
		long size;

		ret = kstrtol(argument, 10, &size);
		if (!ret && size >= 2 * ADS_FRAME_BYTES && size <= ADS_MAX_RING_BYTES &&
		    !sniffer_started)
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

static int start_sniffer(bool capture)
{
	int ret;

	ret = ads_hooks_select_interface(ifdev);
	if (ret)
		return ret;
	if (capture) {
		ret = ads_capture_prepare(buf_size);
		if (ret)
			return ret;
	}

	ads_capture_reset_count();
	ads_policy_reset_counters();
	ret = ads_hooks_start(target_hook, hook_priority);
	if (ret)
		goto stop_capture;

	if (capture) {
		ret = ads_capture_register_device();
		if (ret)
			goto unregister_hooks;
	}
	WRITE_ONCE(sniffer_started, true);
	return 0;

unregister_hooks:
	ads_hooks_stop();
stop_capture:
	ads_capture_stop();
	return ret;
}

bool ads_setup_hooks_active(void)
{
	return READ_ONCE(sniffer_started) && ads_hooks_have_interface();
}

int ads_setup_register(void)
{
	int ret;

	ret = register_chrdev(0, "ads_sniffer", &dev_fops);
	if (ret < 0)
		return ret;
	setup_major = ret;
	return 0;
}

void ads_setup_unregister(void)
{
	unregister_chrdev(setup_major, "ads_sniffer");
}
