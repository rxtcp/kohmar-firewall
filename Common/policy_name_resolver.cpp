#include "policy_name_resolver.h"
#include "../Policy/application/policy_ports.h"
#include "dns_resolver.h"

namespace {
class SystemNameResolver final : public PolicyNameResolver {
public:
  Lookup lookupIpv4(const QString &name, int milliseconds) const override {
    const auto answer = DnsResolver::lookup(name, milliseconds);
    if (!answer.addresses)
      return {std::nullopt, answer.deferred};
    QList<std::uint32_t> addresses;
    for (const auto &address : *answer.addresses)
      if (address.protocol() == QAbstractSocket::IPv4Protocol)
        addresses.append(address.toIPv4Address());
    return {std::move(addresses)};
  }
};
} // namespace

const PolicyNameResolver &systemNameResolver() {
  static const SystemNameResolver resolver;
  return resolver;
}
