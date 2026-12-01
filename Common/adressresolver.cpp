/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "adressresolver.h"

AdressResolver::AdressResolver() {}

QList<QHostAddress> AdressResolver::resolve(QString hostName) {
  QHostInfo hInfo = QHostInfo::fromName(hostName);
  QList<QHostAddress> adrs;
  for (const auto &address : hInfo.addresses())
    if (address.protocol() == QAbstractSocket::IPv4Protocol && !adrs.contains(address))
      adrs.append(address);
  return adrs;
}
