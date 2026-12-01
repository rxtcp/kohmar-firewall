/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */
#include "dbmanager.h"
#include "ads_paths.h"
#include "netlinkmanager.h"
#include <QHostAddress>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLockFile>
#include <QUuid>
#include <algorithm>
#include <limits>
#include <set>
#include <memory>
#include <optional>

namespace {
class Connection {
public:
  explicit Connection(const QString &path = AdsPaths::database(), bool readOnly = false)
      : name(QUuid::createUuid().toString()), db(QSqlDatabase::addDatabase("QSQLITE", name)) {
    db.setDatabaseName(path);
    if (readOnly)
      db.setConnectOptions("QSQLITE_OPEN_READONLY");
  }
  ~Connection() {
    db.close();
    db = QSqlDatabase();
    QSqlDatabase::removeDatabase(name);
  }
  QString name;
  QSqlDatabase db;
};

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

std::optional<Rule> readRule(const QSqlQuery &q) {
  const auto number = [&q](int column, int minimum, int maximum) {
    return readInteger(q.value(column), minimum, maximum);
  };
  const auto id = number(0, 1, std::numeric_limits<int>::max());
  const auto direction = number(1, 1, 2);
  const auto sourcePort = number(4, -1, 65535);
  const auto destinationPort = number(5, -1, 65535);
  const auto protocol = number(6, 0, 3);
  const auto verdict = number(7, 0, 1);
  const auto priority = q.isNull(10) ? id : number(10, 1, std::numeric_limits<int>::max());
  const auto source = q.value(2).toString();
  const auto destination = q.value(3).toString();
  const auto validAddress = [](const QString &address) {
    return address == "-" || QHostAddress(address).protocol() == QAbstractSocket::IPv4Protocol;
  };
  if (!id || !direction || !sourcePort || !destinationPort || !protocol || !verdict || !priority ||
      !validAddress(source) || !validAddress(destination) ||
      (*protocol == 3 && (*sourcePort != -1 || *destinationPort != -1))) {
    qWarning() << "Invalid rule stored in SQLite, row" << q.value(0);
    return std::nullopt;
  }
  return Rule{*id, unsigned(*direction), source, destination, *sourcePort, *destinationPort,
              unsigned(*protocol), unsigned(*verdict), q.value(8).toString(), q.value(9).toString(),
              *priority};
}

enum class Change { Add, Edit, Remove };

bool readRules(QSqlDatabase &database, QList<Rule> &rules, bool legacy = false) {
  QSqlQuery query(database);
  const auto statement = legacy
      ? QStringLiteral("SELECT id_rule,in_out,ip_src,ip_dest,port_src,port_dest,proto,action,dest_name,src_name,"
                       "id_rule FROM rule")
      : selectRules;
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

bool allocateRuleId(QSqlDatabase &database, Rule &rule) {
  QSqlQuery query(database);
  if (!query.exec("SELECT next_id FROM rule_sequence WHERE singleton = 1") || !query.next())
    return false;
  const auto id = query.value(0).toLongLong();
  query.finish();
  if (id < 1 || id > std::numeric_limits<int>::max() ||
      !query.exec("UPDATE rule_sequence SET next_id = next_id + 1 WHERE singleton = 1"))
    return false;
  rule.id_rule = static_cast<int>(id);
  if (!rule.priority)
    rule.priority = rule.id_rule;
  return true;
}

bool writeRule(QSqlDatabase &db, Change action, Rule &r) {
  if (action == Change::Add && !allocateRuleId(db, r))
    return false;

  QSqlQuery q(db);
  if (action == Change::Remove) {
    q.prepare("DELETE FROM rule WHERE id_rule=?");
  } else {
    q.prepare(action == Change::Add
        ? "INSERT INTO rule(in_out,ip_src,ip_dest,port_src,port_dest,proto,action,dest_name,src_name,priority,id_rule) "
          "VALUES(?,?,?,?,?,?,?,?,?,?,?)"
        : "UPDATE rule SET in_out=?,ip_src=?,ip_dest=?,port_src=?,port_dest=?,proto=?,action=?,"
          "dest_name=?,src_name=?,priority=? WHERE id_rule=?");
    for (const auto &v : QVariantList{r.in_out, r.ip_src, r.ip_dest, r.port_src, r.port_dest,
                                      r.proto, r.action, r.host_name_dest, r.host_name_src, r.priority})
      q.addBindValue(v);
  }
  q.addBindValue(r.id_rule);
  if (!q.exec() || q.numRowsAffected() != 1) {
    qWarning() << q.lastError().text();
    return false;
  }
  return true;
}

bool hasName(const QString &name) { return !name.isEmpty() && name != "-"; }

QString dnsGroup(const Rule &r) {
  if (!hasName(r.host_name_src) && !hasName(r.host_name_dest)) return {};
  QJsonArray fields{r.host_name_src, hasName(r.host_name_src) ? QString() : r.ip_src,
                    r.host_name_dest, hasName(r.host_name_dest) ? QString() : r.ip_dest,
                    int(r.in_out), r.port_src, r.port_dest, int(r.proto), int(r.action)};
  return QString::fromUtf8(QJsonDocument(fields).toJson(QJsonDocument::Compact));
}

bool ensurePriorityColumn(QSqlDatabase &db, const QString &table) {
  QSqlQuery query(db);
  if (!query.exec("PRAGMA table_info(" + table + ')'))
    return false;
  bool found = false;
  while (query.next())
    found |= query.value(1).toString() == "priority";
  if (query.lastError().isValid())
    return false;
  query.finish();
  return found || query.exec("ALTER TABLE " + table + " ADD COLUMN priority INTEGER");
}

bool ensureTables(QSqlDatabase &db) {
  QSqlQuery q(db);
  return q.exec("CREATE TABLE IF NOT EXISTS rule (id_rule INTEGER PRIMARY KEY, in_out INTEGER NOT NULL,"
                " ip_src TEXT NOT NULL, ip_dest TEXT NOT NULL, port_src INTEGER NOT NULL, port_dest INTEGER NOT NULL,"
                " proto INTEGER NOT NULL, action INTEGER NOT NULL, dest_name TEXT, src_name TEXT, priority INTEGER)") &&
         ensurePriorityColumn(db, "rule") &&
         q.exec("CREATE TABLE IF NOT EXISTS rule_sequence (singleton INTEGER PRIMARY KEY, next_id INTEGER NOT NULL)") &&
         q.exec("INSERT OR IGNORE INTO rule_sequence SELECT 1, COALESCE(MAX(id_rule),0) + 1 FROM rule") &&
         q.exec("CREATE TABLE IF NOT EXISTS dns_group (group_key TEXT PRIMARY KEY, priority INTEGER)") &&
         ensurePriorityColumn(db, "dns_group") &&
         q.exec("CREATE TABLE IF NOT EXISTS dns_exclusion (group_key TEXT, src TEXT, dst TEXT,"
                " PRIMARY KEY(group_key,src,dst))");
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

bool retireRemovedGroups(QSqlDatabase &db, QSet<QString> candidates) {
  if (candidates.isEmpty())
    return true;
  QSqlQuery q(db);
  if (!q.exec(selectRules + " WHERE src_name != '-' OR dest_name != '-'"))
    return false;
  while (q.next()) {
    const auto rule = readRule(q);
    if (!rule)
      return false;
    candidates.remove(dnsGroup(*rule));
  }
  if (q.lastError().isValid())
    return false;
  q.finish();
  for (const auto &key : candidates) {
    q.prepare("DELETE FROM dns_group WHERE group_key=?");
    q.addBindValue(key);
    if (!q.exec())
      return false;
    q.prepare("DELETE FROM dns_exclusion WHERE group_key=?");
    q.addBindValue(key);
    if (!q.exec())
      return false;
  }
  return true;
}

bool setExcluded(QSqlDatabase &db, const Rule &r, bool excluded) {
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

bool backupRules(QSqlDatabase &db) {
  QSqlQuery query(db);
  for (const auto &table : {QStringLiteral("rule"), QStringLiteral("dns_group"),
                           QStringLiteral("dns_exclusion")})
    if (!query.exec("CREATE TEMP TABLE previous_" + table + " AS SELECT * FROM " + table))
      return false;
  return true;
}

bool restoreRules(QSqlDatabase &db) {
  if (!db.transaction())
    return false;
  QSqlQuery query(db);
  for (const auto &table : {QStringLiteral("rule"), QStringLiteral("dns_group"),
                           QStringLiteral("dns_exclusion")}) {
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

bool mutate(Change action, const QList<Rule *> &rules, NetLinkManager *kernel, bool *pending) {
  if (pending)
    *pending = false;
  Connection connection;
  auto &db = connection.db;
  const QString error = action == Change::Add ? "DB insert error!" :
                        action == Change::Edit ? "Database update error!" : "Deletion error from database!";
  QLockFile writer(AdsPaths::database() + ".policy.lock");
  if (!writer.tryLock(0))
    return report("Saved firewall policy is in use.", {});
  if (!db.open())
    return report(action == Change::Remove ? "Error connecting to database" : "Error connecting to database!", db.lastError());
  if (!db.transaction() || !ensureTables(db) || (kernel && !backupRules(db)))
    return report(error, db.lastError());

  QList<Rule> before, changed;
  if (!readRules(db, before))
    return report(error, db.lastError());
  QSet<QString> removedGroups;
  for (auto *input : rules) {
    Rule r = *input;
    const auto key = dnsGroup(r);
    if (action == Change::Remove && !r.id_rule && !key.isEmpty()) {
      const auto priority = groupPriority(db, key);
      if (!priority.value_or(0) || std::any_of(before.cbegin(), before.cend(), [&](const Rule &candidate) {
            return dnsGroup(candidate) == key;
          }))
        return report(error, db.lastError());
      removedGroups.insert(key);
      changed.append(r);
      continue;
    }
    if (action != Change::Add) {
      const auto existing = std::find_if(before.cbegin(), before.cend(), [&](const Rule &candidate) {
        return candidate.id_rule == r.id_rule;
      });
      if (existing == before.cend())
        return report(error, db.lastError());
      const Rule &old = *existing;
      r.priority = old.priority;
      const auto previousGroup = dnsGroup(old);
      const bool changedEndpoint = old.ip_src != r.ip_src || old.ip_dest != r.ip_dest;
      if (!previousGroup.isEmpty() &&
          (action == Change::Remove || changedEndpoint || key != previousGroup)) {
        if (!setExcluded(db, old, true))
          return report(error, db.lastError());
        removedGroups.insert(previousGroup);
        if (action == Change::Edit) {
          r.host_name_src = "-";
          r.host_name_dest = "-";
        }
      }
    } else {
      const auto priority = key.isEmpty() ? std::optional<int>(0) : groupPriority(db, key);
      if (!priority)
        return report(error, db.lastError());
      r.priority = *priority;
    }
    if (!writeRule(db, action, r))
      return report(error, db.lastError());
    if (action == Change::Add && !key.isEmpty() &&
        (!storeGroup(db, key, r.priority) || !setExcluded(db, r, false)))
      return report(error, db.lastError());
    changed.append(r);
  }

  QList<Rule> desired;
  if (!retireRemovedGroups(db, removedGroups) || !readRules(db, desired) || desired.size() > ADS_MAX_SAVED_RULES)
    return report(error, db.lastError());

  using Status = NetLinkManager::PolicyResult;
  if (!db.commit()) {
    const auto sqlError = db.lastError();
    db.rollback();
    return report(error, sqlError);
  }
  // Persist the desired policy before the external operation so that it can
  // be applied again after a crash or a lost acknowledgement.
  const auto status = kernel ? kernel->replaceSavedRules(desired) : Status::Applied;
  if (status == Status::Rejected) {
    if (!restoreRules(db)) {
      if (pending)
        *pending = true;
      return report("Cannot restore the previous saved policy.", db.lastError());
    }
    return false;
  }
  if (pending)
    *pending = status == Status::Pending;
  for (int i = 0; i < changed.size(); ++i)
    *rules[i] = changed.at(i);
  return true;
}

using Endpoint = QPair<QString, QString>;
using Groups = QMap<QString, QList<Rule>>;
using ResolvedNames = QMap<QString, std::optional<QList<QHostAddress>>>;

std::optional<Rule> readSelector(QSqlDatabase &db, const QString &key) {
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
  Rule base{0, unsigned(direction), group[1].toString(), group[3].toString(),
            sourcePort, destinationPort, unsigned(protocol), unsigned(verdict),
            group[2].toString(), group[0].toString(), *priority};
  const auto validEndpoint = [](const QString &address, const QString &host) {
    return hasName(host) || address == "-" ||
           QHostAddress(address).protocol() == QAbstractSocket::IPv4Protocol;
  };
  if ((!hasName(base.host_name_src) && !hasName(base.host_name_dest)) ||
      !validEndpoint(base.ip_src, base.host_name_src) ||
      !validEndpoint(base.ip_dest, base.host_name_dest))
    return std::nullopt;
  if (!base.priority) {
    Rule sequence{};
    if (!allocateRuleId(db, sequence) || !storeGroup(db, key, sequence.priority))
      return std::nullopt;
    base.priority = sequence.priority;
  }
  return base;
}

bool readGroups(QSqlDatabase &db, const QList<Rule> &rules, Groups &groups) {
  for (const auto &rule : rules) {
    const auto key = dnsGroup(rule);
    if (!key.isEmpty())
      groups[key].append(rule);
  }
  for (auto it = groups.cbegin(); it != groups.cend(); ++it) {
    const auto priority = std::min_element(it->cbegin(), it->cend(), [](const Rule &a, const Rule &b) {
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

QStringList addresses(const QString &host, const QStringList &saved, const ResolvedNames &resolved) {
  QStringList current;
  const auto result = resolved.constFind(host);
  if (result != resolved.cend() && *result) {
    for (const auto &address : **result)
      current.append(address.toString());
  } else {
    current = saved;
  }
  current.removeDuplicates();
  current.sort();
  return current;
}

// Match saved endpoint pairs first, then reuse obsolete IDs for new addresses.
// This also expands legacy databases containing a single row for a DNS name.
bool refreshGroup(QSqlDatabase &db, const QString &key, const QList<Rule> &rows,
                  const ResolvedNames &resolved) {
  const auto selector = readSelector(db, key);
  if (!selector)
    return false;
  const Rule &base = *selector;
  QSet<Endpoint> excluded;
  QSqlQuery q(db);
  q.prepare("SELECT src,dst FROM dns_exclusion WHERE group_key=?");
  q.addBindValue(key);
  if (!q.exec()) return false;
  while (q.next()) excluded.insert({q.value(0).toString(), q.value(1).toString()});
  q.finish();
  QStringList src, dst;
  for (const Rule &r : rows) { src << r.ip_src; dst << r.ip_dest; }
  const auto sources = hasName(base.host_name_src) ? addresses(base.host_name_src, src, resolved)
                                                  : QStringList{base.ip_src};
  const auto destinations = hasName(base.host_name_dest) ? addresses(base.host_name_dest, dst, resolved)
                                                         : QStringList{base.ip_dest};
  std::set<Endpoint> wanted;
  for (const auto &s : sources)
    for (const auto &d : destinations) {
      if (!excluded.contains({s, d}))
        wanted.insert({s, d});
      if (wanted.size() > ADS_MAX_SAVED_RULES)
        return false;
    }
  QList<Rule> stale;
  for (Rule r : rows) {
    if (!wanted.erase({r.ip_src, r.ip_dest})) {
      stale.append(r);
    } else if (r.priority != base.priority) {
      r.priority = base.priority;
      if (!writeRule(db, Change::Edit, r))
        return false;
    }
  }
  for (const auto &endpoint : wanted) {
    bool insert = stale.isEmpty();
    Rule r = insert ? base : stale.takeFirst();
    r.priority = base.priority;
    r.ip_src = endpoint.first;
    r.ip_dest = endpoint.second;
    if (!writeRule(db, insert ? Change::Add : Change::Edit, r)) return false;
  }
  for (auto &r : stale)
    if (!writeRule(db, Change::Remove, r)) return false;
  return true;
}
}

DbManager::DbManager() = default;
bool DbManager::addToDb(Rule *r) { return addRules({r}, nullptr); }
bool DbManager::addRules(const QList<Rule *> &rules, NetLinkManager *kernel, bool *pending) {
  return mutate(Change::Add, rules, kernel, pending);
}
bool DbManager::updateInDb(Rule *r, NetLinkManager *kernel, bool *pending) {
  return mutate(Change::Edit, {r}, kernel, pending);
}
bool DbManager::removeFromDb(int id, NetLinkManager *kernel, bool *pending) {
  Rule r{};
  r.id_rule = id;
  return removeFromDb(r, kernel, pending);
}
bool DbManager::removeFromDb(const Rule &rule, NetLinkManager *kernel, bool *pending) {
  Rule copy = rule;
  return mutate(Change::Remove, {&copy}, kernel, pending);
}

bool DbManager::loadBootPolicy(const QString &path, QList<Rule> &rules) {
  Connection connection(path, true);
  if (!connection.db.open())
    return report("Cannot open saved policy " + path, connection.db.lastError());
  const auto schema = connection.db.record("rule");
  QList<Rule> loaded;
  if (schema.isEmpty() || !readRules(connection.db, loaded, schema.indexOf("priority") == -1) ||
      loaded.size() > ADS_MAX_SAVED_RULES)
    return report("Invalid saved policy " + path, connection.db.lastError());
  QMap<QString, int> priorities;
  for (const auto &rule : loaded) {
    const auto key = dnsGroup(rule);
    if (!key.isEmpty())
      priorities[key] = std::min(priorities.value(key, rule.priority), rule.priority);
  }
  for (auto &rule : loaded)
    rule.priority = priorities.value(dnsGroup(rule), rule.priority);
  rules.swap(loaded);
  return true;
}

QList<Rule *> *DbManager::getRulesFromDb(bool *success, bool refreshNames, bool includeInactive) {
  if (success)
    *success = false;
  auto result = std::make_unique<QList<Rule *>>();
  Connection connection;
  auto &db = connection.db;
  QLockFile writer(AdsPaths::database() + ".policy.lock");
  if (!writer.tryLock(0)) {
    report("Saved firewall policy is in use.", {});
    return result.release();
  }
  if (!db.open()) {
    report("Error connecting to database!", db.lastError());
    return result.release();
  }
  QList<Rule> rules;
  Groups groups;
  bool ok = db.transaction() && ensureTables(db) && readRules(db, rules);
  if (ok && (refreshNames || includeInactive))
    ok = readGroups(db, rules, groups);
  if (ok && refreshNames && !groups.isEmpty()) {
    // Release the database transaction before potentially slow DNS lookups.
    ok = db.commit();
    writer.unlock();
    ResolvedNames resolved;
    for (auto it = groups.cbegin(); ok && it != groups.cend(); ++it) {
      const auto selector = QJsonDocument::fromJson(it.key().toUtf8()).array();
      if (selector.size() != 9) {
        ok = false;
        break;
      }
      for (const auto &host : {selector[0].toString(), selector[2].toString()})
        if (hasName(host) && !resolved.contains(host))
          resolved.insert(host, AdressResolver::resolve(host));
    }
    groups.clear();
    rules.clear();
    ok = ok && writer.tryLock(0) && db.transaction() && readRules(db, rules) && readGroups(db, rules, groups);
    for (auto it = groups.cbegin(); ok && it != groups.cend(); ++it)
      ok = refreshGroup(db, it.key(), it.value(), resolved);
    rules.clear();
    groups.clear();
    ok = ok && readRules(db, rules) && (!includeInactive || readGroups(db, rules, groups));
  }
  ok = ok && rules.size() <= ADS_MAX_SAVED_RULES;
  for (auto it = groups.cbegin(); ok && includeInactive && it != groups.cend(); ++it) {
    if (!it->isEmpty())
      continue;
    if (const auto selector = readSelector(db, it.key()))
      rules.append(*selector);
    else
      ok = false;
  }
  if (!ok || !db.commit()) {
    const auto error = db.lastError();
    db.rollback();
    report("Database read error!", error);
    return result.release();
  }
  for (const auto &rule : rules)
    result->append(new Rule(rule));
  if (success)
    *success = true;
  return result.release();
}
