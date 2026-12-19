#ifndef ADS_HOOKS_H
#define ADS_HOOKS_H

#include <linux/types.h>

struct seq_file;
void ads_hooks_stats(struct seq_file *output);
int ads_hooks_register_notifier(void);
void ads_hooks_unregister_notifier(void);
int ads_hooks_select_interface(const char *name);
bool ads_hooks_have_interface(void);
int ads_hooks_start(int target, int priority);
void ads_hooks_stop(void);
void ads_hooks_set_min_packet_size(int size);
s64 ads_hooks_filtered_count(void);

#endif
