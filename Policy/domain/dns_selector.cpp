#include "dns_selector.h"

#include <QUrl>
#include <set>
#include <utility>

namespace policy {

bool DnsEndpoint::isName(const QString &value) { return !value.isEmpty() && value != "-"; }

QString DnsEndpoint::canonicalName(const QString &value) {
  if (!isName(value))
    return value;
  const auto trimmed = value.trimmed();
  const auto ascii = QUrl::toAce(trimmed).toLower();
  return ascii.isEmpty() ? trimmed.toCaseFolded() : QString::fromLatin1(ascii);
}

DnsEndpoint::Addresses DnsEndpoint::addresses(std::optional<QStringList> lookup, QStringList cached,
                                              QStringList saved) const {
  if (!usesDns())
    return {{literal}, false};
  if (!lookup && !cached.isEmpty())
    return {std::move(cached), false};

  auto selected = lookup ? std::move(*lookup) : std::move(saved);
  selected.removeDuplicates();
  return {std::move(selected), true};
}

DnsSelector::ManualChange DnsSelector::changePair(bool sameSelector, bool removing,
                                                  const DnsAddressPair &before, const DnsAddressPair &after) {
  if (removing)
    return ManualChange::Exclude;
  return sameSelector && before == after ? ManualChange::KeepTracking : ManualChange::Pin;
}

std::optional<DnsSelector::Expansion> DnsSelector::expand(const QStringList &sources,
                                                          const QStringList &destinations,
                                                          const QSet<DnsAddressPair> &excluded,
                                                          const QList<ResolvedPair> &current,
                                                          int remaining) const {
  const auto capacity = remaining + int(current.size());
  std::set<DnsAddressPair> wanted;
  for (const auto &source : sources) {
    for (const auto &destination : destinations) {
      if (!excluded.contains({source, destination}))
        wanted.emplace(source, destination);
      if (wanted.size() > static_cast<size_t>(capacity))
        return std::nullopt;
    }
  }

  Expansion expansion{{}, {}, capacity - static_cast<int>(wanted.size())};
  for (const auto &pair : current) {
    if (!wanted.erase(pair.address))
      expansion.changes.append(ResolvedPairChange::Remove);
    else
      expansion.changes.append(pair.priority.value == priority.value ? ResolvedPairChange::Keep
                                                                     : ResolvedPairChange::SetPriority);
  }
  for (const auto &pair : wanted)
    expansion.added.append(pair);
  return expansion;
}

} // namespace policy
