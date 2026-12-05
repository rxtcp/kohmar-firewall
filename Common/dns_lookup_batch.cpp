#include "dns_lookup_batch.h"
#include "adressresolver.h"

#include <utility>

void DnsLookupBatch::resolve(const QString &host) {
  if (answers.contains(host) || Clock::now() >= deadline)
    return;
  const auto answer = AdressResolver::resolve(host);
  std::optional<QStringList> addresses;
  if (answer) {
    addresses.emplace();
    for (const auto &address : *answer)
      if (address.protocol() == QAbstractSocket::IPv4Protocol)
        addresses->append(address.toString());
  }
  answers.insert(host, std::move(addresses));
}

std::optional<QStringList> DnsLookupBatch::addresses(const QString &host) const {
  return answers.value(host);
}
