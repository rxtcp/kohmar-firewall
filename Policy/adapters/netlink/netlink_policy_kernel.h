#ifndef ADS_NETLINK_POLICY_KERNEL_H
#define ADS_NETLINK_POLICY_KERNEL_H

#include "../../application/policy_ports.h"

class NetLinkManager;

std::shared_ptr<const PolicyKernel> bindPolicyKernel(NetLinkManager *link);

#endif
