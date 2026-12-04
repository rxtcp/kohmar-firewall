/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 */
#ifndef PROC_FS_H_
#define PROC_FS_H_

#include <linux/seq_file.h>

static struct proc_dir_entry *ads_proc;

static int show_capture_stats(struct seq_file *output, void *unused)
{
  seq_printf(output, "grabbed %lld packets\nmodule filtered %lld packets\nunclassified drops %lld packets\n",
             atomic64_read(&got_p), atomic64_read(&filtered_packets),
             atomic64_read(&unclassified_drops));
  return 0;
}

static int init_procfs(void)
{
  ads_proc = proc_create_single("ads_drv", 0400, NULL, show_capture_stats);
  return ads_proc ? 0 : -ENOMEM;
}

static void remove_proc(void)
{
  proc_remove(ads_proc);
}

#endif /* PROC_FS_H_ */
