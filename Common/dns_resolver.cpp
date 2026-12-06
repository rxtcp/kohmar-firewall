/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "dns_resolver.h"
#include <QUrl>
#include <atomic>
#include <chrono>
#include <future>
#include <memory>
#include <netdb.h>
#include <netinet/in.h>
#include <thread>
#include <vector>

DnsResolver::DnsResolver() {}

namespace {
std::atomic<unsigned> pendingLookups{0};
constexpr unsigned maxPendingLookups = 8;

std::optional<std::vector<uint32_t>> resolveIpv4(const char *name) {
  addrinfo hints{};
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo *entries = nullptr;
  const int status = getaddrinfo(name, nullptr, &hints, &entries);
  if (status == EAI_NONAME
#ifdef EAI_NODATA
      || status == EAI_NODATA
#endif
  )
    return std::vector<uint32_t>{};
  if (status != 0)
    return std::nullopt;
  std::unique_ptr<addrinfo, decltype(&freeaddrinfo)> owner(entries, freeaddrinfo);
  std::vector<uint32_t> addresses;
  for (auto *entry = entries; entry; entry = entry->ai_next) {
    if (entry->ai_family != AF_INET || entry->ai_addrlen < sizeof(sockaddr_in))
      continue;
    const auto *ipv4 = reinterpret_cast<const sockaddr_in *>(entry->ai_addr);
    addresses.push_back(ntohl(ipv4->sin_addr.s_addr));
  }
  return addresses;
}
} // namespace

DnsResolver::Lookup DnsResolver::lookup(QString hostName, int milliseconds) {
  if (milliseconds <= 0)
    return {std::nullopt, true};
  const auto name = QUrl::toAce(hostName).toStdString();
  if (name.empty())
    return {QList<QHostAddress>{}};
  if (pendingLookups.fetch_add(1) >= maxPendingLookups) {
    --pendingLookups;
    return {std::nullopt, true};
  }

  std::future<std::optional<std::vector<uint32_t>>> result;
  try {
    std::packaged_task<std::optional<std::vector<uint32_t>>()> task(
        [name] { return resolveIpv4(name.c_str()); });
    result = task.get_future();
    std::thread([task = std::move(task)]() mutable {
      task();
      --pendingLookups;
    }).detach();
  } catch (const std::exception &) {
    --pendingLookups;
    return {};
  }
  // Blocking NSS providers can outlive the caller. The detached operation
  // owns its input, and the process-wide limit bounds unfinished requests.
  if (result.wait_for(std::chrono::milliseconds(milliseconds)) != std::future_status::ready)
    return {};
  std::optional<std::vector<uint32_t>> addresses;
  try {
    addresses = result.get();
  } catch (const std::exception &) {
    return {};
  }
  if (!addresses)
    return {};
  QList<QHostAddress> converted;
  for (const auto value : *addresses) {
    const QHostAddress address(value);
    if (!converted.contains(address))
      converted.append(address);
  }
  return {std::move(converted)};
}

std::optional<QList<QHostAddress>> DnsResolver::resolve(QString hostName) {
  return lookup(std::move(hostName), 1000).addresses;
}
