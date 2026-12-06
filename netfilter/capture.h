#ifndef ADS_CAPTURE_H
#define ADS_CAPTURE_H

#include <linux/types.h>

struct ads_capture_ring;
struct sk_buff;

/* The setup path serializes these operations. Stop after draining the hooks. */
int ads_capture_prepare(long bytes);
int ads_capture_register_device(void);
void ads_capture_stop(void);
void ads_capture_reset_count(void);
s64 ads_capture_count(void);

/* The hook may borrow the ring until its packet callback returns. */
struct ads_capture_ring *ads_capture_active(void);
void ads_capture_packet(struct ads_capture_ring *ring, struct sk_buff *skb,
			int offset, int length, unsigned int direction);
void ads_capture_report_loss(struct ads_capture_ring *ring);

#endif
