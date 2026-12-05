#ifndef POLICY_DNS_SELECTOR_H
#define POLICY_DNS_SELECTOR_H

#include "saved_policy.h"

#include <QPair>
#include <QSet>
#include <QStringList>

namespace policy {

using DnsAddressPair = QPair<QString, QString>;

struct DnsEndpoint {
  QString name;
  QString literal;

  static bool isName(const QString &value);
  static QString canonicalName(const QString &value);
  bool usesDns() const { return isName(name); }

  struct Addresses {
    QStringList values;
    bool updateCache;
  };

  Addresses addresses(std::optional<QStringList> lookup, QStringList cached, QStringList saved) const;
};

struct DnsSelector {
  DnsEndpoint source;
  DnsEndpoint destination;
  RulePriority priority;

  bool usesDns() const { return source.usesDns() || destination.usesDns(); }

  enum class ManualChange { KeepTracking, Exclude, Pin };
  static ManualChange changePair(bool sameSelector, bool removing, const DnsAddressPair &before,
                                 const DnsAddressPair &after);

  enum class ResolvedPairChange { Keep, SetPriority, Remove };
  struct ResolvedPair {
    DnsAddressPair address;
    RulePriority priority;
  };
  struct Expansion {
    QList<DnsAddressPair> added;
    QList<ResolvedPairChange> changes; // One decision for each current row, in input order.
    int remaining;
  };
  std::optional<Expansion> expand(const QStringList &sources, const QStringList &destinations,
                                  const QSet<DnsAddressPair> &excluded, const QList<ResolvedPair> &current,
                                  int remaining) const;
};

} // namespace policy

#endif
