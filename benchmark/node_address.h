#pragma once

#include <QHostAddress>

namespace benchmark {
inline bool isPrivateNodeAddress(const QString &host) {
  const QHostAddress address(host);
  return address.protocol() == QAbstractSocket::IPv4Protocol && address.toString() == host &&
         (address.isInSubnet(QHostAddress("10.0.0.0"), 8) ||
          address.isInSubnet(QHostAddress("172.16.0.0"), 12) ||
          address.isInSubnet(QHostAddress("192.168.0.0"), 16));
}
} // namespace benchmark
