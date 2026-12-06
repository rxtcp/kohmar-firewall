/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef ADS_DNS_RESOLVER_H
#define ADS_DNS_RESOLVER_H

#include <QHostAddress>
#include <QList>
#include <QString>
#include <QStringList>
#include <optional>

class DnsResolver {
public:
  DnsResolver();
  struct Lookup {
    std::optional<QList<QHostAddress>> addresses;
    bool deferred = false;
  };

  static Lookup lookup(QString hostName, int milliseconds);
  // An empty answer is authoritative. A resolver failure leaves the result unset.
  static std::optional<QList<QHostAddress>> resolve(QString hostName);
};

#endif // ADS_DNS_RESOLVER_H
