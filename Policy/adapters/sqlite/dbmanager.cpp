/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */
#include "dbmanager.h"
#include "../../domain/dns_selector.h"
#include "../../../Runtime/data/ads_paths.h"
#include "sqlite_rule_row.h"
#include "sqlite_policy_schema.h"
#include <QAbstractSocket>
#include <QDebug>
#include <QDir>
#include <QFileInfo>
#include <QHostAddress>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLockFile>
#include <QMap>
#include <QSet>
#include <QSqlDatabase>
#include <QSqlError>
#include <QSqlQuery>
#include <QSqlRecord>
#include <QStringList>
#include <QVariant>
#include <algorithm>
#include <limits>
#include <memory>
#include <optional>
#include <utility>

namespace {
bool report(const QString &message, const QSqlError &detail) {
  qWarning() << message << detail.text();
  return false;
}

const QString selectRules = QStringLiteral(
    "SELECT id_rule,in_out,ip_src,ip_dest,port_src,port_dest,proto,action,dest_name,src_name,priority FROM rule");

std::optional<int> readInteger(const QVariant &field, int minimum, int maximum) {
  bool ok = false;
  const auto value = field.toString().toLongLong(&ok);
  if (!ok || value < minimum || value > maximum)
    return std::nullopt;
  return static_cast<int>(value);
}

std::optional<SqliteRuleRow> readRule(const QSqlQuery &q) {
  const auto number = [&q](int column, int minimum, int maximum) {
    return readInteger(q.value(column), minimum, maximum);
  };
  const auto id = number(0, 1, std::numeric_limits<int>::max());
  const auto direction = number(1, 1, 2);
  const auto sourcePort = number(4, -1, 65535);
  const auto destinationPort = number(5, -1, 65535);
  const auto protocol = number(6, 0, 3);
  const auto verdict = number(7, 0, 1);
  const auto priority = q.isNull(10) ? std::optional{0} : number(10, 1, std::numeric_limits<int>::max());
  const auto enabled = number(11, 0, 1);
  const auto source = q.value(2).toString();
  const auto destination = q.value(3).toString();
  const auto validAddress = [](QString address) {
    policy::extractPrefix(address);
    return address == "-" || QHostAddress(address).protocol() == QAbstractSocket::IPv4Protocol;
  };
  if (!id || !direction || !sourcePort || !destinationPort || !protocol || !verdict || !priority ||
      !enabled || !validAddress(source) || !validAddress(destination) ||
      (*protocol == 3 && (*sourcePort != -1 || *destinationPort != -1))) {
    qWarning() << "Invalid rule stored in SQLite, row" << q.value(0);
    return std::nullopt;
  }
  return SqliteRuleRow{*id,
                       unsigned(*direction),
                       source,
                       destination,
                       *sourcePort,
                       *destinationPort,
                       unsigned(*protocol),
                       unsigned(*verdict),
                       q.value(8).toString(),
                       q.value(9).toString(),
                       policy::RulePriority::effective({*priority}, {*id}).value,
                       bool(*enabled)};
}

using Change = DbManager::Change;
using ChangeError = policy::RuleChangeError;

bool readRules(QSqlDatabase &database, QList<SqliteRuleRow> &rules, bool legacy = false) {
  QSqlQuery query(database);
  auto statement =
      legacy ? QStringLiteral(
                   "SELECT id_rule,in_out,ip_src,ip_dest,port_src,port_dest,proto,action,dest_name,src_name,"
                   "id_rule FROM rule")
             : selectRules;
  statement.replace(" FROM rule",
                    database.record("rule").contains("enabled") ? ",enabled FROM rule" : ",1 FROM rule");
  if (!query.exec(statement + " ORDER BY id_rule DESC"))
    return false;
  while (query.next()) {
    const auto rule = readRule(query);
    if (!rule)
      return false;
    rules.append(*rule);
  }
  return !query.lastError().isValid();
}

bool allocateRuleId(QSqlDatabase &database, SqliteRuleRow &rule) {
  QSqlQuery query(database);
  if (!query.exec("SELECT next_id FROM rule_sequence WHERE singleton = 1") || !query.next())
    return false;
  const auto id = readInteger(query.value(0), 1, std::numeric_limits<int>::max());
  query.finish();
  if (!id || !query.exec("UPDATE rule_sequence SET next_id = next_id + 1 WHERE singleton = 1"))
    return false;
  rule.id_rule = *id;
  rule.priority = policy::RulePriority::effective({rule.priority}, {rule.id_rule}).value;
  return true;
}

bool writeRule(QSqlDatabase &db, Change action, SqliteRuleRow &r) {
  if (action == Change::Add && !allocateRuleId(db, r))
    return false;

  QSqlQuery q(db);
  if (action == Change::Remove) {
    q.prepare("DELETE FROM rule WHERE id_rule=?");
  } else {
    q.prepare(action == Change::Add
                  ? "INSERT INTO "
                    "rule(in_out,ip_src,ip_dest,port_src,port_dest,proto,action,dest_name,src_name,priority,"
                    "enabled,id_rule) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)"
                  : "UPDATE rule SET in_out=?,ip_src=?,ip_dest=?,port_src=?,port_dest=?,proto=?,action=?,"
                    "dest_name=?,src_name=?,priority=?,enabled=? WHERE id_rule=?");
    for (const auto &v :
         QVariantList{r.in_out, r.ip_src, r.ip_dest, r.port_src, r.port_dest, r.proto, r.action,
                      r.host_name_dest, r.host_name_src, r.priority, int(r.enabled)})
      q.addBindValue(v);
  }
  q.addBindValue(r.id_rule);
  if (!q.exec() || q.numRowsAffected() != 1) {
    qWarning() << q.lastError().text();
    return false;
  }
  return true;
}

QString dnsGroup(const SqliteRuleRow &r) {
  const policy::DnsSelector selector{
      {r.host_name_src, r.ip_src}, {r.host_name_dest, r.ip_dest}, {r.priority}};
  if (!selector.usesDns())
    return {};
  const auto &source = selector.source;
  const auto &destination = selector.destination;
  QJsonArray fields{policy::DnsEndpoint::canonicalName(source.name),
                    source.usesDns() ? QString() : source.literal,
                    policy::DnsEndpoint::canonicalName(destination.name),
                    destination.usesDns() ? QString() : destination.literal,
                    int(r.in_out),
                    r.port_src,
                    r.port_dest,
                    int(r.proto),
                    int(r.action)};
  return QString::fromUtf8(QJsonDocument(fields).toJson(QJsonDocument::Compact));
}

bool storeGroup(QSqlDatabase &db, const QString &key, int priority) {
  QSqlQuery q(db);
  q.prepare("INSERT INTO dns_group (group_key,priority) VALUES(?,?) "
            "ON CONFLICT(group_key) DO UPDATE SET priority=COALESCE(dns_group.priority,excluded.priority)");
  q.addBindValue(key);
  q.addBindValue(priority);
  return q.exec();
}

std::optional<int> groupPriority(QSqlDatabase &db, const QString &key) {
  QSqlQuery query(db);
  query.prepare("SELECT priority FROM dns_group WHERE group_key=?");
  query.addBindValue(key);
  if (!query.exec())
    return std::nullopt;
  if (!query.next())
    return query.lastError().isValid() ? std::nullopt : std::optional<int>(0);
  if (query.isNull(0))
    return 0; // A group migrated from the original schema has no priority yet.
  return readInteger(query.value(0), 1, std::numeric_limits<int>::max());
}

bool removeDnsGroup(QSqlDatabase &db, const QString &key) {
  QSqlQuery q(db);
  for (const QString &table : {QStringLiteral("dns_group"), QStringLiteral("dns_exclusion"),
                               QStringLiteral("dns_endpoint")}) {
    q.prepare("DELETE FROM " + table + " WHERE group_key=?");
    q.addBindValue(key);
    if (!q.exec())
      return false;
  }
  return true;
}

bool setExcluded(QSqlDatabase &db, const SqliteRuleRow &r, bool excluded) {
  const auto group = dnsGroup(r);
  if (group.isEmpty()) return true;
  QSqlQuery q(db);
  q.prepare(excluded ? "INSERT OR IGNORE INTO dns_exclusion VALUES(?,?,?)"
                     : "DELETE FROM dns_exclusion WHERE group_key=? AND src=? AND dst=?");
  q.addBindValue(group);
  q.addBindValue(r.ip_src);
  q.addBindValue(r.ip_dest);
  return q.exec();
}

const QStringList policyTables{"rule", "dns_group", "dns_exclusion", "dns_endpoint"};

bool backupRules(QSqlDatabase &db) {
  QSqlQuery query(db);
  for (const auto &table : policyTables)
    if (!query.exec("CREATE TEMP TABLE previous_" + table + " AS SELECT * FROM " + table))
      return false;
  return true;
}

std::optional<int> dataVersion(QSqlDatabase &db) {
  QSqlQuery query(db);
  if (query.exec("PRAGMA data_version") && query.next())
    return readInteger(query.value(0), std::numeric_limits<int>::min(), std::numeric_limits<int>::max());
  return std::nullopt;
}

bool restoreRules(QSqlDatabase &db, int committedVersion) {
  QSqlQuery query(db);
  if (!query.exec("BEGIN IMMEDIATE"))
    return false;
  // The filesystem lock covers ADS writers. Also guard against edits made
  // by applications that write SQLite directly.
  if (dataVersion(db) != committedVersion) {
    db.rollback();
    return false;
  }
  for (const auto &table : policyTables) {
    if (!query.exec("DELETE FROM " + table) ||
        !query.exec("INSERT INTO " + table + " SELECT * FROM previous_" + table)) {
      db.rollback();
      return false;
    }
  }
  if (db.commit())
    return true;
  db.rollback();
  return false;
}

} // namespace

class DbManager::CommittedChange::Write {
public:
  Write(const QString &path, bool keepPrevious)
      : connection(path), writer(path + ".policy.lock"), keepPrevious(keepPrevious) {}

  QSqlDatabase &database() { return connection.database(); }
  bool lock() { return writer.tryLock(0); }
  bool begin() {
    auto &db = database();
    QSqlQuery query(db);
    if (!query.exec("BEGIN IMMEDIATE")) {
      beginError = query.lastError();
      return false;
    }
    return sqlite_policy::ensureTables(db) && (!keepPrevious || backupRules(db));
  }
  QSqlError transactionError() const { return beginError; }

  bool commit(const QString &message) {
    auto &db = database();
    if (keepPrevious) {
      version = dataVersion(db);
      if (!version)
        return report(message, db.lastError());
    }
    if (db.commit())
      return true;
    const auto error = db.lastError();
    db.rollback();
    return report(message, error);
  }

  bool restore() {
    auto &db = database();
    if (version && restoreRules(db, *version))
      return true;
    return report("Cannot restore the previous saved policy.", db.lastError());
  }

private:
  QSqlError beginError;
  sqlite_policy::Connection connection;
  QLockFile writer;
  const bool keepPrevious;
  std::optional<int> version;
};

DbManager::CommittedChange::CommittedChange(std::unique_ptr<Write> write, policy::SavedPolicy saved,
                                            QList<SqliteRuleRow> rows)
    : write(std::move(write)), saved(std::move(saved)), rows(std::move(rows)) {}

DbManager::CommittedChange::CommittedChange(CommittedChange &&) noexcept = default;
DbManager::CommittedChange::~CommittedChange() = default;

QList<SqliteRuleRow> DbManager::CommittedChange::takeRows() { return std::move(rows); }

bool DbManager::CommittedChange::restore() { return write->restore(); }

QString DbManager::databaseIdentity(const QString &path) {
  if (path.isEmpty())
    return {};
  const QFileInfo file(path);
  const auto identity = file.canonicalFilePath();
  if (!identity.isEmpty())
    return identity;
  if (file.isSymLink() || file.fileName().isEmpty())
    return {};
  const auto parent = file.dir().canonicalPath();
  return parent.isEmpty() ? QString{} : QDir(parent).filePath(file.fileName());
}

bool DbManager::initializePolicy(const QString &path) {
  const auto identity = databaseIdentity(path);
  if (identity.isEmpty())
    return report("Cannot resolve policy database path " + path, {});
  CommittedChange::Write write(identity, false);
  if (!write.lock())
    return report("Saved firewall policy is in use.", {});
  if (!write.database().open())
    return report("Cannot open saved policy " + identity, write.database().lastError());
  if (!write.begin())
    return report("Cannot initialize saved policy " + identity, write.transactionError());
  return write.commit("Cannot commit the initial policy schema.");
}

DbManager::Commit DbManager::commitChange(Change action, const QList<SqliteRuleRow> &rules, bool keepPrevious,
                                          const QString &database) {
  const auto selectedPath = database.isEmpty() ? AdsPaths{}.database() : database;
  const auto path = databaseIdentity(selectedPath);
  if (path.isEmpty()) {
    report("Cannot resolve policy database path " + selectedPath, {});
    return ChangeError::Storage;
  }
  auto write = std::make_unique<CommittedChange::Write>(path, keepPrevious);
  auto &db = write->database();
  const QString error = action == Change::Add ? "DB insert error!" :
                        action == Change::Edit ? "Database update error!" : "Deletion error from database!";
  const auto fail = [&](const QString &message, const QSqlError &failure = {}) {
    const auto detail = failure.isValid() ? failure : db.lastError();
    report(message, detail);
    const auto code = detail.nativeErrorCode();
    if (code == "5" || code == "6")
      return ChangeError::StorageBusy;
    return ChangeError::Storage;
  };
  if (!write->lock()) {
    report("Saved firewall policy is in use.", {});
    return ChangeError::StorageBusy;
  }
  if (!db.open())
    return fail(action == Change::Remove ? "Error connecting to database" : "Error connecting to database!");
  if (!write->begin())
    return fail(error, write->transactionError());

  QList<SqliteRuleRow> before, changed;
  if (!readRules(db, before))
    return fail(error);
  if (action == Change::Reorder) {
    if (before.size() != rules.size() || rules.isEmpty())
      return ChangeError::InvalidRule;
    QMap<int, SqliteRuleRow> remaining;
    for (const auto &row : std::as_const(before))
      remaining.insert(row.id_rule, row);
    QSet<QString> assigned;
    QString previous;
    int priority = 0;
    for (const auto &item : rules) {
      auto row = remaining.take(item.id_rule);
      if (!row.id_rule)
        return ChangeError::InvalidRule;
      // All addresses in one DNS selector must keep a common priority and ID order.
      const auto group = dnsGroup(row);
      if (group.isEmpty() || group != previous) {
        ++priority;
        if (!group.isEmpty()) {
          if (assigned.contains(group))
            return ChangeError::InvalidRule;
          assigned.insert(group);
          QSqlQuery update(db);
          update.prepare("UPDATE dns_group SET priority=? WHERE group_key=?");
          update.addBindValue(priority);
          update.addBindValue(group);
          if (!update.exec() || update.numRowsAffected() != 1)
            return fail(error, update.lastError());
        }
      } else if (changed.last().id_rule >= row.id_rule) {
        return ChangeError::InvalidRule;
      }
      previous = group;
      row.priority = priority;
      if (!writeRule(db, Change::Edit, row))
        return fail(error);
      changed.append(row);
    }
  } else {
    QList<std::pair<int, policy::CreateRule>> existingCriteria;
    if (action != Change::Remove) {
      for (const auto &row : before) {
        const auto criteria = ruleCriteria(row);
        if (!criteria)
          return fail(error);
        existingCriteria.append({row.id_rule, *criteria});
      }
    }
    for (SqliteRuleRow r : rules) {
      const auto key = dnsGroup(r);
      if (action == Change::Remove && !r.id_rule && !key.isEmpty()) {
        const auto priority = groupPriority(db, key);
        if (!priority.value_or(0) ||
            std::any_of(before.cbegin(), before.cend(),
                        [&](const SqliteRuleRow &candidate) { return dnsGroup(candidate) == key; }) ||
            !removeDnsGroup(db, key))
          return fail(error);
        changed.append(r);
        continue;
      }
      if (action != Change::Add) {
        const auto existing =
            std::find_if(before.cbegin(), before.cend(),
                         [&](const SqliteRuleRow &candidate) { return candidate.id_rule == r.id_rule; });
        if (existing == before.cend())
          return fail(error);
        const SqliteRuleRow &old = *existing;
        if (!r.priority)
          r.priority = old.priority;
        if (action == Change::Edit && !key.isEmpty() && r.priority != old.priority)
          return ChangeError::InvalidRule;
        const auto previousGroup = dnsGroup(old);
        if (!previousGroup.isEmpty()) {
          using ManualChange = policy::DnsSelector::ManualChange;
          const auto change =
              policy::DnsSelector::changePair(key == previousGroup, action == Change::Remove,
                                              {old.ip_src, old.ip_dest}, {r.ip_src, r.ip_dest});
          if (change != ManualChange::KeepTracking && !setExcluded(db, old, true))
            return fail(error);
          if (change == ManualChange::Pin) {
            r.host_name_src = "-";
            r.host_name_dest = "-";
          }
        }
      } else {
        const auto priority = key.isEmpty() ? std::optional<int>(0) : groupPriority(db, key);
        if (!priority)
          return fail(error);
        if (*priority && r.priority && r.priority != *priority)
          return ChangeError::InvalidRule;
        if (*priority)
          r.priority = *priority;
      }
      const auto criteria = action != Change::Remove ? ruleCriteria(r) : std::nullopt;
      if (action != Change::Remove) {
        if (!criteria)
          return ChangeError::InvalidRule;
        const bool duplicate =
            std::any_of(existingCriteria.cbegin(), existingCriteria.cend(), [&](const auto &entry) {
              return entry.first != r.id_rule && policy::sameRuleCriteria(entry.second, *criteria);
            });
        if (duplicate) {
          if (action == Change::Add)
            continue;
          return ChangeError::Duplicate;
        }
      }
      if (action == Change::Add && before.size() + changed.size() == policy::SavedPolicy::ruleLimit)
        return ChangeError::RuleLimit;
      if (!writeRule(db, action, r))
        return fail(error);
      if (action == Change::Add && !key.isEmpty() &&
          (!storeGroup(db, key, r.priority) || !setExcluded(db, r, false)))
        return fail(error);
      changed.append(r);
      if (criteria && action == Change::Add)
        existingCriteria.append({r.id_rule, *criteria});
    }
  }
  if (action == Change::Add && changed.isEmpty())
    return rules.isEmpty() ? ChangeError::InvalidRule : ChangeError::Duplicate;

  QList<SqliteRuleRow> desired;
  if (!readRules(db, desired) || desired.size() > policy::SavedPolicy::ruleLimit)
    return fail(error);
  auto snapshot = makeSavedPolicy(desired);
  if (!snapshot)
    return fail(error);

  if (!write->commit(error))
    return ChangeError::Storage;
  return CommittedChange(std::move(write), std::move(*snapshot), std::move(changed));
}

namespace {
using Groups = QMap<QString, QList<SqliteRuleRow>>;

std::optional<SqliteRuleRow> readSelector(QSqlDatabase &db, const QString &key) {
  const auto group = QJsonDocument::fromJson(key.toUtf8()).array();
  if (group.size() != 9)
    return std::nullopt;
  const int direction = group[4].toInt(-1), sourcePort = group[5].toInt(-2),
            destinationPort = group[6].toInt(-2), protocol = group[7].toInt(-1),
            verdict = group[8].toInt(-1);
  if (direction < 1 || direction > 2 || sourcePort < -1 || sourcePort > 65535 ||
      destinationPort < -1 || destinationPort > 65535 || protocol < 0 || protocol > 3 ||
      verdict < 0 || verdict > 1 || (protocol == 3 && (sourcePort != -1 || destinationPort != -1)))
    return std::nullopt;
  const auto priority = groupPriority(db, key);
  if (!priority)
    return std::nullopt;
  SqliteRuleRow base{0,
                     unsigned(direction),
                     group[1].toString(),
                     group[3].toString(),
                     sourcePort,
                     destinationPort,
                     unsigned(protocol),
                     unsigned(verdict),
                     group[2].toString(),
                     group[0].toString(),
                     *priority};
  const policy::DnsSelector selector{
      {base.host_name_src, base.ip_src}, {base.host_name_dest, base.ip_dest}, {base.priority}};
  const auto validEndpoint = [](const policy::DnsEndpoint &endpoint) {
    auto address = endpoint.literal;
    if (policy::extractPrefix(address) > 32)
      return false;
    return endpoint.usesDns() || endpoint.literal == "-" ||
           QHostAddress(address).protocol() == QAbstractSocket::IPv4Protocol;
  };
  if (!selector.usesDns() || !validEndpoint(selector.source) || !validEndpoint(selector.destination))
    return std::nullopt;
  if (!base.priority) {
    SqliteRuleRow sequence{};
    if (!allocateRuleId(db, sequence) || !storeGroup(db, key, sequence.priority))
      return std::nullopt;
    base.priority = sequence.priority;
  }
  return base;
}

bool readGroups(QSqlDatabase &db, const QList<SqliteRuleRow> &rules, Groups &groups) {
  for (const auto &rule : rules) {
    const auto key = dnsGroup(rule);
    if (!key.isEmpty())
      groups[key].append(rule);
  }
  for (auto it = groups.cbegin(); it != groups.cend(); ++it) {
    const auto priority =
        std::min_element(it->cbegin(), it->cend(), [](const SqliteRuleRow &a, const SqliteRuleRow &b) {
          return a.priority < b.priority;
        })->priority;
    if (!storeGroup(db, it.key(), priority))
      return false;
  }
  QSqlQuery query(db);
  if (!query.exec("SELECT group_key FROM dns_group"))
    return false;
  while (query.next()) {
    const auto key = query.value(0).toString();
    if (!groups.contains(key))
      groups.insert(key, {});
  }
  return !query.lastError().isValid();
}

std::optional<QStringList> readCachedAddresses(QSqlDatabase &db, const QString &key, int side) {
  QSqlQuery query(db);
  query.prepare("SELECT address FROM dns_endpoint WHERE group_key=? AND side=?");
  query.addBindValue(key);
  query.addBindValue(side);
  if (!query.exec())
    return std::nullopt;
  QStringList cached;
  while (query.next())
    cached.append(query.value(0).toString());
  if (query.lastError().isValid())
    return std::nullopt;
  return cached;
}

bool replaceCachedAddresses(QSqlDatabase &db, const QString &key, int side, const QStringList &addresses) {
  QSqlQuery query(db);
  query.prepare("DELETE FROM dns_endpoint WHERE group_key=? AND side=?");
  query.addBindValue(key);
  query.addBindValue(side);
  if (!query.exec())
    return false;
  query.prepare("INSERT INTO dns_endpoint VALUES(?,?,?)");
  for (const auto &address : addresses) {
    query.bindValue(0, key);
    query.bindValue(1, side);
    query.bindValue(2, address);
    if (!query.exec())
      return false;
  }
  return true;
}

std::optional<QStringList> groupAddresses(QSqlDatabase &db, const QString &key, int side,
                                          const policy::DnsEndpoint &endpoint, QStringList saved,
                                          const PolicyNameResolver::Answers &resolved) {
  if (!endpoint.usesDns())
    return endpoint.addresses({}, {}, {}).values;
  std::optional<QStringList> lookup;
  if (const auto answer = resolved.value(policy::DnsEndpoint::canonicalName(endpoint.name))) {
    lookup.emplace();
    for (const auto address : *answer)
      lookup->append(QHostAddress(address).toString());
  }
  auto cached = lookup ? std::optional{QStringList{}} : readCachedAddresses(db, key, side);
  if (!cached)
    return std::nullopt;
  auto selected = endpoint.addresses(std::move(lookup), std::move(*cached), std::move(saved));
  if (selected.updateCache && !replaceCachedAddresses(db, key, side, selected.values))
    return std::nullopt;
  return std::move(selected.values);
}

std::optional<QSet<policy::DnsAddressPair>> readExcludedPairs(QSqlDatabase &db, const QString &key) {
  QSqlQuery query(db);
  query.prepare("SELECT src,dst FROM dns_exclusion WHERE group_key=?");
  query.addBindValue(key);
  if (!query.exec())
    return std::nullopt;
  QSet<policy::DnsAddressPair> excluded;
  while (query.next())
    excluded.insert({query.value(0).toString(), query.value(1).toString()});
  if (query.lastError().isValid())
    return std::nullopt;
  return excluded;
}

// An unchanged pair keeps its rule ID. A new pair inherits the selector's
// priority and receives a new ID, even if it replaces a retired pair.
bool refreshGroup(QSqlDatabase &db, const QString &key, const QList<SqliteRuleRow> &rows,
                  const PolicyNameResolver::Answers &resolved, int &remaining) {
  const auto row = readSelector(db, key);
  if (!row)
    return false;
  const SqliteRuleRow &base = *row;
  const policy::DnsSelector selector{
      {base.host_name_src, base.ip_src}, {base.host_name_dest, base.ip_dest}, {base.priority}};
  const auto excluded = readExcludedPairs(db, key);
  if (!excluded)
    return false;
  QStringList src, dst;
  QList<policy::DnsSelector::ResolvedPair> current;
  for (const auto &rule : rows) {
    src.append(rule.ip_src);
    dst.append(rule.ip_dest);
    current.append({{rule.ip_src, rule.ip_dest}, {rule.priority}});
  }
  QSqlQuery q(db);
  if (!q.exec("SAVEPOINT dns_refresh"))
    return false;
  const auto sources = groupAddresses(db, key, 0, selector.source, std::move(src), resolved);
  const auto destinations = groupAddresses(db, key, 1, selector.destination, std::move(dst), resolved);
  if (!sources || !destinations)
    return false;

  const auto expansion = selector.expand(*sources, *destinations, *excluded, current, remaining);
  if (!expansion) {
    qWarning() << "DNS expansion exceeds the saved rule limit. Retaining the previous rules for" << key;
    return q.exec("ROLLBACK TO dns_refresh") && q.exec("RELEASE dns_refresh");
  }
  remaining = expansion->remaining;
  QList<SqliteRuleRow> stale;
  using PairChange = policy::DnsSelector::ResolvedPairChange;
  for (decltype(rows.size()) i = 0; i < rows.size(); ++i) {
    if (expansion->changes.at(i) == PairChange::Remove) {
      stale.append(rows.at(i));
    } else if (expansion->changes.at(i) == PairChange::SetPriority) {
      SqliteRuleRow rule = rows.at(i);
      rule.priority = selector.priority.value;
      if (!writeRule(db, Change::Edit, rule))
        return false;
    }
  }
  for (const auto &endpoint : expansion->added) {
    SqliteRuleRow r = base;
    r.ip_src = endpoint.first;
    r.ip_dest = endpoint.second;
    if (!writeRule(db, Change::Add, r)) return false;
  }
  for (auto &r : stale)
    if (!writeRule(db, Change::Remove, r)) return false;
  return q.exec("RELEASE dns_refresh");
}

std::optional<QStringList> groupNames(const Groups &groups) {
  QStringList names;
  for (auto it = groups.cbegin(); it != groups.cend(); ++it) {
    const auto selector = QJsonDocument::fromJson(it.key().toUtf8()).array();
    if (selector.size() != 9)
      return std::nullopt;
    for (const auto &host : {selector[0].toString(), selector[2].toString()})
      if (policy::DnsEndpoint::isName(host))
        names.append(host);
  }
  return names;
}

bool refreshGroups(QSqlDatabase &db, const Groups &groups, QList<SqliteRuleRow>::size_type rulesCount,
                   const PolicyNameResolver::Answers &resolved) {
  if (rulesCount > policy::SavedPolicy::ruleLimit)
    return false;
  int remaining = policy::SavedPolicy::ruleLimit - static_cast<int>(rulesCount);
  for (auto it = groups.cbegin(); it != groups.cend(); ++it)
    if (!refreshGroup(db, it.key(), it.value(), resolved, remaining))
      return false;
  return true;
}

bool appendInactiveSelectors(QSqlDatabase &db, const Groups &groups, QList<SqliteRuleRow> &rules) {
  for (auto it = groups.cbegin(); it != groups.cend(); ++it) {
    if (!it->isEmpty())
      continue;
    const auto selector = readSelector(db, it.key());
    if (!selector)
      return false;
    rules.append(*selector);
  }
  return true;
}

std::optional<QList<SqliteRuleRow>>
readOnlyPolicy(const QString &path, const PolicyNameResolver::Refresh &refresh, bool includeInactive) {
  // DNS expansion needs stable selector priorities and temporary rule IDs.
  // Use the normal SQLite policy code on a consistent read-only copy.
  sqlite_policy::Connection copy(":memory:", sqlite_policy::Connection::Mode::Uri);
  auto &db = copy.database();
  QList<SqliteRuleRow> rules;
  Groups groups;
  if (!db.open() || !sqlite_policy::copyPolicy(db, path) || !readRules(db, rules) ||
      rules.size() > policy::SavedPolicy::ruleLimit || !readGroups(db, rules, groups))
    return std::nullopt;
  if (refresh) {
    const auto names = groupNames(groups);
    if (!names || !refreshGroups(db, groups, rules.size(), refresh(*names)))
      return std::nullopt;
    rules.clear();
    groups.clear();
    if (!readRules(db, rules) || (includeInactive && !readGroups(db, rules, groups)))
      return std::nullopt;
  }
  if (includeInactive && !appendInactiveSelectors(db, groups, rules))
    return std::nullopt;
  return rules;
}

std::optional<DbManager::StoredPolicy> storedPolicy(QList<SqliteRuleRow> rows,
                                                    std::unique_ptr<QLockFile> writer = {}) {
  QList<SqliteRuleRow> desired;
  for (const auto &rule : rows)
    if (rule.id_rule > 0)
      desired.append(rule);
  auto snapshot = makeSavedPolicy(desired);
  if (!snapshot)
    return std::nullopt;
  return DbManager::StoredPolicy{std::move(rows), std::move(*snapshot), std::move(writer)};
}
} // namespace

std::optional<DbManager::StoredPolicy> DbManager::readBootPolicy(const QString &path,
                                                                 const PolicyNameResolver::Refresh &refresh) {
  if (refresh) {
    if (!QFileInfo::exists(path)) {
      report("Cannot open saved policy " + path, {});
      return std::nullopt;
    }
    auto fresh = readOnlyPolicy(path, refresh, false);
    if (fresh)
      return storedPolicy(std::move(*fresh));
    report("Invalid saved policy " + path, {});
    return std::nullopt;
  }
  sqlite_policy::Connection connection(path, sqlite_policy::Connection::Mode::ReadOnly);
  auto &db = connection.database();
  if (!db.open()) {
    report("Cannot open saved policy " + path, db.lastError());
    return std::nullopt;
  }
  const auto schema = db.record("rule");
  QList<SqliteRuleRow> loaded;
  if (!sqlite_policy::supportedSchema(db) || schema.isEmpty() ||
      !readRules(db, loaded, schema.indexOf("priority") == -1) ||
      loaded.size() > policy::SavedPolicy::ruleLimit) {
    report("Invalid saved policy " + path, db.lastError());
    return std::nullopt;
  }
  QMap<QString, int> priorities;
  for (const auto &rule : loaded) {
    const auto key = dnsGroup(rule);
    if (!key.isEmpty())
      priorities[key] = std::min(priorities.value(key, rule.priority), rule.priority);
  }
  for (auto &rule : loaded)
    rule.priority = priorities.value(dnsGroup(rule), rule.priority);
  return storedPolicy(std::move(loaded));
}

std::optional<DbManager::StoredPolicy> DbManager::readSavedPolicy(const PolicyNameResolver::Refresh &refresh,
                                                                  bool includeInactive,
                                                                  const QString &database) {
  const auto selectedPath = database.isEmpty() ? AdsPaths{}.database() : database;
  const auto path = databaseIdentity(selectedPath);
  if (path.isEmpty()) {
    report("Cannot resolve policy database path " + selectedPath, {});
    return std::nullopt;
  }
  const QFileInfo status(path);
  const bool readOnly = status.isFile() && !status.isWritable();
  auto writer = std::make_unique<QLockFile>(path + ".policy.lock");
  if (!writer->tryLock(0) && (!readOnly || writer->error() != QLockFile::PermissionError)) {
    report("Saved firewall policy is in use.", {});
    return std::nullopt;
  }
  if (readOnly) {
    auto rows = readOnlyPolicy(path, refresh, includeInactive);
    return rows ? storedPolicy(std::move(*rows), std::move(writer)) : std::nullopt;
  }

  sqlite_policy::Connection connection(path);
  auto &db = connection.database();
  if (!db.open()) {
    report("Error connecting to database!", db.lastError());
    return std::nullopt;
  }
  QList<SqliteRuleRow> rules;
  Groups groups;
  bool ok = db.transaction() && sqlite_policy::ensureTables(db) && readRules(db, rules);
  if (ok && (refresh || includeInactive))
    ok = readGroups(db, rules, groups);
  if (ok && refresh && !groups.isEmpty()) {
    // Release the database transaction before potentially slow DNS lookups.
    const auto names = groupNames(groups);
    ok = names && db.commit();
    writer->unlock();
    const auto resolved = ok ? refresh(*names) : PolicyNameResolver::Answers{};
    groups.clear();
    rules.clear();
    ok = ok && writer->tryLock(0) && db.transaction() && readRules(db, rules) && readGroups(db, rules, groups);
    ok = ok && refreshGroups(db, groups, rules.size(), resolved);
    rules.clear();
    groups.clear();
    ok = ok && readRules(db, rules) && (!includeInactive || readGroups(db, rules, groups));
  }
  ok = ok && rules.size() <= policy::SavedPolicy::ruleLimit;
  ok = ok && (!includeInactive || appendInactiveSelectors(db, groups, rules));
  if (!ok || !db.commit()) {
    const auto error = db.lastError();
    db.rollback();
    report("Database read error!", error);
    return std::nullopt;
  }
  return storedPolicy(std::move(rules), std::move(writer));
}
