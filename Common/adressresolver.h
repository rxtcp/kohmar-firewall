/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef ADRESSRESOLVER_H
#define ADRESSRESOLVER_H

#include <QHostAddress>
#include <QList>
#include <QString>
#include <QStringList>
#include <optional>

class AdressResolver {
public:
  AdressResolver();
  // An empty answer is authoritative. A resolver failure leaves the result unset.
  static std::optional<QList<QHostAddress>> resolve(QString hostName);
};

#endif // ADRESSRESOLVER_H
