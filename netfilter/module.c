/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Staroletov, Chudov
 */

#include <linux/module.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>

#include "capture.h"
#include "genl.h"
#include "hooks.h"
#include "policy.h"
#include "setup.h"

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("linux-ai-firewall");
MODULE_AUTHOR("sergey_staroletov, roman_chudov");

static struct proc_dir_entry *ads_proc;

static int show_capture_stats(struct seq_file *output, void *unused)
{
	seq_printf(output,
		   "grabbed %lld packets\nmodule filtered %lld packets\n"
		   "unclassified drops %lld packets\n",
		   ads_capture_count(), ads_hooks_filtered_count(),
		   ads_policy_unclassified_drops());
	ads_hooks_stats(output);
	return 0;
}

/* The control paths have been removed before draining the packet path. */
static void stop_runtime(void)
{
	ads_policy_release_owners();
	ads_hooks_stop();
	ads_capture_stop();
	ads_policy_destroy();
}

static int __init ads_init(void)
{
	int ret;

	ret = ads_hooks_register_notifier();
	if (ret)
		return ret;
	ret = ads_genl_register();
	if (ret)
		goto unregister_notifier;
	ret = ads_setup_register();
	if (ret)
		goto unregister_genl;
	ads_proc = proc_create_single("ads_drv", 0400, NULL, show_capture_stats);
	if (!ads_proc) {
		ret = -ENOMEM;
		goto unregister_setup;
	}

	return 0;

unregister_setup:
	ads_setup_unregister();
unregister_genl:
	ads_genl_unregister();
unregister_notifier:
	ads_hooks_unregister_notifier();
	stop_runtime();
	return ret;
}

static void __exit ads_exit(void)
{
	proc_remove(ads_proc);
	ads_setup_unregister();
	ads_genl_unregister();
	ads_hooks_unregister_notifier();
	stop_runtime();
}

module_init(ads_init);
module_exit(ads_exit);
