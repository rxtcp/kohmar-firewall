/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef ADS_TEST_WIRE_LAYOUT_H
#define ADS_TEST_WIRE_LAYOUT_H

#include "../KernelAbi/ads_abi.h"

#ifdef __KERNEL__
#include <linux/build_bug.h>
#include <linux/stddef.h>
#else
#include <stddef.h>
#endif

static_assert(ADS_RING_VERSION == 3);
static_assert(ADS_GENL_VERSION == 3);
static_assert(sizeof(struct AdsRingInfo) == 8);
static_assert(sizeof(struct AdsCaptureInfo) == 24);
static_assert(__alignof__(struct AdsCaptureInfo) == 8);
static_assert(offsetof(struct AdsCaptureInfo, captured_at_ns) == 8);
static_assert(offsetof(struct AdsCaptureInfo, dropped_before) == 16);
static_assert(sizeof(struct AdsRingControl) == 28);
static_assert(offsetof(struct AdsRingControl, publication) == 24);
static_assert(ADS_FRAME_SEQUENCE_OFFSET == 2016);

static_assert(sizeof(struct Command) == 48);
static_assert(offsetof(struct Command, list_generation) == 44);
static_assert(sizeof(struct DynamicRuleFromKernel) == 36);
static_assert(offsetof(struct DynamicRuleFromKernel, address_flags) == 32);
static_assert(sizeof(struct AdsListedRule) == 44);
static_assert(offsetof(struct AdsListedRule, matched_high) == 40);
static_assert(offsetof(struct AdsRulePage, rules) == 12);
static_assert(sizeof(struct AdsRulePage) == 2828);
static_assert(sizeof(struct AdsFirewallState) == 20);
static_assert(offsetof(struct AdsFirewallState, hooks_active) == 16);

#endif
