obj-m := ads_netfilter.o
ads_netfilter-y := module.o setup.o genl.o policy.o capture.o hooks.o

# Detect the split-out GSO header for both the compiler and Sparse.
ifneq ($(wildcard $(srctree)/include/net/gso.h),)
ccflags-y += -DADS_HAS_NET_GSO_H
endif

KDIR := /lib/modules/$(shell uname -r)/build

.PHONY: all rebuild
all:
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules

# Objects from a different kernel tree can be newer than the running kernel's headers.
rebuild:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules
