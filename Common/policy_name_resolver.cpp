#include "policy_name_resolver.h"
#include "../Policy/application/policy_ports.h"
#include "dns_resolver.h"

namespace {
class SystemNameResolver final : public PolicyNameResolver {
public:
  std::optional<QList<std::uint32_t>> lookupIpv4(const QString &name) const override {
    const auto answer = DnsResolver::resolve(name);
    if (!answer)
      return std::nullopt;
    QList<std::uint32_t> addresses;
    for (const auto &address : *answer)
      if (address.protocol() == QAbstractSocket::IPv4Protocol)
        addresses.append(address.toIPv4Address());
    return addresses;
  }
};
} // namespace

const PolicyNameResolver &systemNameResolver() {
  static const SystemNameResolver resolver;
  return resolver;
}
