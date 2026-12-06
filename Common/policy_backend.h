#ifndef ADS_POLICY_BACKEND_H
#define ADS_POLICY_BACKEND_H

#include "../Policy/application/policy_ports.h"

class NetLinkManager;

const PolicyStore &sqlitePolicyStore();
std::unique_ptr<const PolicyStore> sqlitePolicyStoreFor(const QString &database);
std::shared_ptr<const PolicyKernel> bindPolicyKernel(NetLinkManager *link);

#endif
