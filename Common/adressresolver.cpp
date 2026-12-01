/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "adressresolver.h"
#include <QUrl>
#include <memory>
#include <netdb.h>
#include <netinet/in.h>

AdressResolver::AdressResolver() {}

std::optional<QList<QHostAddress>> AdressResolver::resolve(QString hostName) {
  const auto name = QUrl::toAce(hostName);
  if (name.isEmpty())
    return QList<QHostAddress>{};
  addrinfo hints{};
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo *entries = nullptr;
  const int status = getaddrinfo(name.constData(), nullptr, &hints, &entries);
  if (status == EAI_NONAME
#ifdef EAI_NODATA
      || status == EAI_NODATA
#endif
  )
    return QList<QHostAddress>{};
  if (status != 0)
    return std::nullopt;
  std::unique_ptr<addrinfo, decltype(&freeaddrinfo)> owner(entries, freeaddrinfo);
  QList<QHostAddress> addresses;
  for (auto *entry = entries; entry; entry = entry->ai_next) {
    if (entry->ai_family != AF_INET || entry->ai_addrlen < sizeof(sockaddr_in))
      continue;
    const auto *ipv4 = reinterpret_cast<const sockaddr_in *>(entry->ai_addr);
    const QHostAddress address(ntohl(ipv4->sin_addr.s_addr));
    if (!addresses.contains(address))
      addresses.append(address);
  }
  return addresses;
}
