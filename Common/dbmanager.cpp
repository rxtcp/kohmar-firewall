/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */
#include "dbmanager.h"
#include "ads_paths.h"
#include "netlinkmanager.h"
#include <QJsonArray>
#include <QJsonDocument>
#include <QUuid>
#include <algorithm>
#include <limits>
#include <set>
#include <memory>

namespace {
class Connection {
public:
  Connection() : name(QUuid::createUuid().toString()), db(QSqlDatabase::addDatabase("QSQLITE", name)) {
    db.setDatabaseName(AdsPaths::database());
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
#ifndef ADS_DAEMON
  QMessageBox box;
  box.setText(message);
  box.exec();
#endif
  return false;
}

const QString selectRules = QStringLiteral(
    "SELECT id_rule,in_out,ip_src,ip_dest,port_src,port_dest,proto,action,dest_name,src_name FROM rule");
Rule readRule(const QSqlQuery &q) {
  return {q.value(0).toInt(), q.value(1).toUInt(), q.value(2).toString(), q.value(3).toString(),
          q.value(4).toInt(), q.value(5).toInt(), q.value(6).toUInt(), q.value(7).toUInt(),
          q.value(8).toString(), q.value(9).toString()};
}

enum class Change { Add, Edit, Remove };

bool writeRule(QSqlDatabase &db, Change action, Rule &r) {
  QSqlQuery q(db);
  if (action == Change::Remove) {
    q.prepare("DELETE FROM rule WHERE id_rule=?");
  } else {
    q.prepare(action == Change::Add
        ? "INSERT INTO rule(in_out,ip_src,ip_dest,port_src,port_dest,proto,action,dest_name,src_name) "
          "VALUES(?,?,?,?,?,?,?,?,?)"
        : "UPDATE rule SET in_out=?,ip_src=?,ip_dest=?,port_src=?,port_dest=?,proto=?,action=?,"
          "dest_name=?,src_name=? WHERE id_rule=?");
    for (const auto &v : QVariantList{r.in_out, r.ip_src, r.ip_dest, r.port_src, r.port_dest,
                                      r.proto, r.action, r.host_name_dest, r.host_name_src})
      q.addBindValue(v);
  }
  if (action != Change::Add) q.addBindValue(r.id_rule);
  if (!q.exec() || q.numRowsAffected() != 1) {
    qWarning() << q.lastError().text();
    return false;
  }
  if (action == Change::Add) {
    const auto id = q.lastInsertId().toLongLong();
    if (id < 1 || id > std::numeric_limits<int>::max()) return false;
    r.id_rule = static_cast<int>(id);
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

bool ensureDnsTables(QSqlDatabase &db) {
  QSqlQuery q(db);
  return q.exec("CREATE TABLE IF NOT EXISTS dns_group (group_key TEXT PRIMARY KEY)") &&
         q.exec("CREATE TABLE IF NOT EXISTS dns_exclusion (group_key TEXT, src TEXT, dst TEXT,"
                " PRIMARY KEY(group_key,src,dst))");
}

bool storeGroup(QSqlDatabase &db, const QString &key) {
  QSqlQuery q(db);
  q.prepare("INSERT OR IGNORE INTO dns_group VALUES(?)");
  q.addBindValue(key);
  return q.exec();
}

bool retireRemovedGroups(QSqlDatabase &db, QSet<QString> candidates) {
  if (candidates.isEmpty())
    return true;
  QSqlQuery q(db);
  if (!q.exec(selectRules + " WHERE src_name != '-' OR dest_name != '-'"))
    return false;
  while (q.next())
    candidates.remove(dnsGroup(readRule(q)));
  if (q.lastError().isValid())
    return false;
  q.finish();
  for (const auto &key : candidates) {
    q.prepare("DELETE FROM dns_group WHERE group_key=?");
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

bool applyKernel(NetLinkManager &kernel, Change action, const Rule &r) {
  if (action == Change::Add) return kernel.sendRuleToKernel(&r);
  if (action == Change::Edit) return kernel.updateRuleInKernel(&r);
  return kernel.deleteRuleFromKernel(&r);
}

bool mutate(Change action, const QList<Rule *> &rules, NetLinkManager *kernel) {
  Connection connection;
  auto &db = connection.db;
  const QString error = action == Change::Add ? "DB insert error!" :
                        action == Change::Edit ? "Database update error!" : "Deletion error from database!";
  if (!db.open())
    return report(action == Change::Remove ? "Error connecting to database" : "Error connecting to database!", db.lastError());
  if (!db.transaction()) return report(error, db.lastError());
  if (!ensureDnsTables(db)) return report(error, db.lastError());

  QList<Rule> changed, previous;
  QSet<QString> removedGroups;
  for (auto *input : rules) {
    Rule r = *input;
    Rule old = r;
    if (action != Change::Add) {
      QSqlQuery q(db);
      q.prepare(selectRules + " WHERE id_rule=?");
      q.addBindValue(r.id_rule);
      if (!q.exec() || !q.next()) return report(error, q.lastError());
      old = readRule(q);
      q.finish();
      const auto previousGroup = dnsGroup(old);
      const bool changedEndpoint = old.ip_src != r.ip_src || old.ip_dest != r.ip_dest;
      if (!previousGroup.isEmpty() &&
          (action == Change::Remove || changedEndpoint || dnsGroup(r) != previousGroup)) {
        if (!setExcluded(db, old, true)) return report(error, db.lastError());
        removedGroups.insert(previousGroup);
        if (action == Change::Edit) {
          r.host_name_src = "-";
          r.host_name_dest = "-";
        }
      }
    } else {
      const auto key = dnsGroup(r);
      if (!key.isEmpty() && (!storeGroup(db, key) || !setExcluded(db, r, false)))
        return report(error, db.lastError());
    }
    if (!writeRule(db, action, r)) return report(error, db.lastError());
    changed.append(r);
    previous.append(action == Change::Add ? r : old);
  }
  if (!retireRemovedGroups(db, removedGroups))
    return report(error, db.lastError());

  int acknowledged = 0;
  if (kernel) {
    for (const Rule &r : changed) {
      if (!applyKernel(*kernel, action, r)) break;
      ++acknowledged;
    }
  }
  const bool accepted = !kernel || acknowledged == changed.size();
  if (!accepted || !db.commit()) {
    const auto sqlError = db.lastError();
    const auto undo = action == Change::Add ? Change::Remove : action == Change::Remove ? Change::Add : Change::Edit;
    while (acknowledged > 0) {
      if (!applyKernel(*kernel, undo, previous.at(--acknowledged)))
        qWarning() << "Could not restore kernel rule" << previous.at(acknowledged).id_rule;
    }
    db.rollback();
    return accepted ? report(error, sqlError) : false;
  }
  for (int i = 0; i < changed.size(); ++i) *rules[i] = changed.at(i);
  return true;
}

using Endpoint = QPair<QString, QString>;

QStringList addresses(const QString &host, const QStringList &saved) {
  QStringList current;
  if (hasName(host)) {
    for (const auto &address : AdressResolver::resolve(host))
      if (address.protocol() == QAbstractSocket::IPv4Protocol) current << address.toString();
  }
  if (current.isEmpty()) current = saved;
  current.removeDuplicates();
  current.sort();
  return current;
}

// Match saved endpoint pairs first, then reuse obsolete IDs for new addresses.
// This also expands legacy databases containing a single row for a DNS name.
bool refreshGroup(QSqlDatabase &db, const QString &key, const QList<Rule> &rows) {
  const auto group = QJsonDocument::fromJson(key.toUtf8()).array();
  if (group.size() != 9)
    return false;
  const Rule base{0, unsigned(group[4].toInt()), group[1].toString(), group[3].toString(),
                  group[5].toInt(), group[6].toInt(), unsigned(group[7].toInt()),
                  unsigned(group[8].toInt()), group[2].toString(), group[0].toString()};
  QSet<Endpoint> excluded;
  QSqlQuery q(db);
  q.prepare("SELECT src,dst FROM dns_exclusion WHERE group_key=?");
  q.addBindValue(key);
  if (!q.exec()) return false;
  while (q.next()) excluded.insert({q.value(0).toString(), q.value(1).toString()});
  q.finish();
  QStringList src, dst;
  for (const Rule &r : rows) { src << r.ip_src; dst << r.ip_dest; }
  const auto sources = hasName(base.host_name_src) ? addresses(base.host_name_src, src)
                                                  : QStringList{base.ip_src};
  const auto destinations = hasName(base.host_name_dest) ? addresses(base.host_name_dest, dst)
                                                         : QStringList{base.ip_dest};
  std::set<Endpoint> wanted;
  for (const auto &s : sources)
    for (const auto &d : destinations)
      if (!excluded.contains({s, d})) wanted.insert({s, d});
  QList<Rule> stale;
  for (const Rule &r : rows)
    if (!wanted.erase({r.ip_src, r.ip_dest})) stale.append(r);
  for (const auto &endpoint : wanted) {
    bool insert = stale.isEmpty();
    Rule r = insert ? base : stale.takeFirst();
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
bool DbManager::addRules(const QList<Rule *> &rules, NetLinkManager *kernel) {
  return mutate(Change::Add, rules, kernel);
}
bool DbManager::updateInDb(Rule *r, NetLinkManager *kernel) {
  return mutate(Change::Edit, {r}, kernel);
}
bool DbManager::removeFromDb(int id, NetLinkManager *kernel) {
  Rule r{};
  r.id_rule = id;
  return mutate(Change::Remove, {&r}, kernel);
}

QList<Rule *> *DbManager::getRulesFromDb(bool *success) {
  if (success) *success = false;
  auto result = std::unique_ptr<QList<Rule *>>(new QList<Rule *>);
  Connection connection;
  auto &db = connection.db;
  if (!db.open()) {
    report("Error connecting to database!", db.lastError());
    return result.release();
  }
  QMap<QString, QList<Rule>> groups;
  QSqlQuery query(db);
  bool ok = db.transaction() && ensureDnsTables(db) && query.exec(selectRules + " ORDER BY id_rule");
  while (ok && query.next()) {
    const auto r = readRule(query);
    const auto key = dnsGroup(r);
    if (!key.isEmpty()) groups[key].append(r);
  }
  ok = ok && !query.lastError().isValid();
  query.finish();
  // Persist the selectors from databases that only stored materialized endpoints.
  for (auto it = groups.cbegin(); ok && it != groups.cend(); ++it)
    ok = storeGroup(db, it.key());
  if (ok) ok = query.exec("SELECT group_key FROM dns_group");
  while (ok && query.next()) {
    const auto key = query.value(0).toString();
    if (!groups.contains(key))
      groups.insert(key, {});
  }
  ok = ok && !query.lastError().isValid();
  query.finish();
  for (auto it = groups.cbegin(); ok && it != groups.cend(); ++it)
    ok = refreshGroup(db, it.key(), it.value());
  if (ok) ok = query.exec(selectRules + " ORDER BY id_rule DESC");
  while (ok && query.next()) result->append(new Rule(readRule(query)));
  ok = ok && !query.lastError().isValid();
  query.finish();
  if (!ok || !db.commit()) {
    qDeleteAll(*result);
    result->clear();
    report("Database read error!", query.lastError().isValid() ? query.lastError() : db.lastError());
  } else if (success) *success = true;
  return result.release();
}
