#ifndef ADS_SETUP_H
#define ADS_SETUP_H

#include <linux/types.h>

int ads_setup_register(void);
void ads_setup_unregister(void);
bool ads_setup_hooks_active(void);

#endif
