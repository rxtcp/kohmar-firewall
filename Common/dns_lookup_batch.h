#ifndef ADS_DNS_LOOKUP_BATCH_H
#define ADS_DNS_LOOKUP_BATCH_H

#include <QMap>
#include <QStringList>
#include <chrono>
#include <optional>

class DnsLookupBatch {
public:
  void resolve(const QString &host);
  std::optional<QStringList> addresses(const QString &host) const;

private:
  using Clock = std::chrono::steady_clock;
  const Clock::time_point deadline = Clock::now() + std::chrono::seconds(3);
  QMap<QString, std::optional<QStringList>> answers;
};

#endif
