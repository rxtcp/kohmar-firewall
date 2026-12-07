#ifndef ADS_SQLITE_POLICY_STORE_H
#define ADS_SQLITE_POLICY_STORE_H

#include "../../application/policy_ports.h"

const PolicyStore &sqlitePolicyStore();
std::unique_ptr<const PolicyStore> sqlitePolicyStoreFor(const QString &database);

#endif
