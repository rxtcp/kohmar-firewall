#ifndef ADS_POLICY_BACKEND_H
#define ADS_POLICY_BACKEND_H

#include "../Policy/application/policy_ports.h"

class NetLinkManager;

const PolicyStore &sqlitePolicyStore();
std::shared_ptr<const PolicyKernel> bindPolicyKernel(NetLinkManager *link);

#endif
