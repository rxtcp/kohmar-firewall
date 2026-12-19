#include "sqlite_policy_schema.h"
#include "../../domain/dns_selector.h"

#include <QFileInfo>
#include <QDebug>
#include <QJsonArray>
#include <QJsonDocument>
#include <QSet>
#include <QSqlError>
#include <QSqlQuery>
#include <QSqlRecord>
#include <QUuid>
#include <QUrl>
#include <optional>

namespace sqlite_policy {
Connection::Connection(const QString &path, Mode mode)
    : name(QUuid::createUuid().toString()), db(QSqlDatabase::addDatabase("QSQLITE", name)) {
  db.setDatabaseName(path);
  if (mode == Mode::ReadOnly)
    db.setConnectOptions("QSQLITE_OPEN_READONLY");
  if (mode == Mode::Uri)
    db.setConnectOptions("QSQLITE_OPEN_URI");
}

Connection::~Connection() {
  db.close();
  db = QSqlDatabase();
  QSqlDatabase::removeDatabase(name);
}

namespace {
constexpr int currentVersion = 2;

std::optional<int> schemaVersion(QSqlDatabase &db, const QString &attached = {}) {
  QSqlQuery query(db);
  if (!query.exec(attached.isEmpty() ? "PRAGMA user_version" : "PRAGMA persisted.user_version") ||
      !query.next())
    return std::nullopt;
  bool parsed = false;
  const int version = query.value(0).toInt(&parsed);
  if (!parsed || version < 0 || version > currentVersion) {
    qWarning().noquote() << "Unsupported saved policy schema version" << query.value(0).toString() << "in"
                         << (attached.isEmpty() ? db.databaseName() : attached) << "(supports through"
                         << currentVersion << ")";
    return std::nullopt;
  }
  return version;
}

bool normalizeSelectorKeys(QSqlDatabase &db) {
  QSqlQuery read(db);
  if (!read.exec("SELECT group_key FROM dns_group"))
    return false;
  QList<QPair<QString, QString>> migrations;
  while (read.next()) {
    const auto old = read.value(0).toString();
    auto selector = QJsonDocument::fromJson(old.toUtf8()).array();
    if (selector.size() != 9)
      continue;
    const auto source = policy::DnsEndpoint::canonicalName(selector[0].toString());
    const auto destination = policy::DnsEndpoint::canonicalName(selector[2].toString());
    if (source == selector[0].toString() && destination == selector[2].toString())
      continue;
    selector[0] = source;
    selector[2] = destination;
    migrations.append({old, QString::fromUtf8(QJsonDocument(selector).toJson(QJsonDocument::Compact))});
  }
  if (read.lastError().isValid())
    return false;
  read.finish();
  auto execute = [&](const QString &statement, const QString &old, const QString &migrated = QString{}) {
    QSqlQuery query(db);
    query.prepare(statement);
    if (!migrated.isEmpty())
      query.addBindValue(migrated);
    query.addBindValue(old);
    return query.exec();
  };
  for (const auto &[old, migrated] : migrations) {
    if (!execute("INSERT INTO dns_group SELECT ?,priority FROM dns_group WHERE group_key=? "
                 "ON CONFLICT(group_key) DO UPDATE SET "
                 "priority=COALESCE(MIN(dns_group.priority,excluded.priority),"
                 "dns_group.priority,excluded.priority)",
                 old, migrated) ||
        !execute("INSERT OR IGNORE INTO dns_exclusion SELECT ?,src,dst FROM dns_exclusion WHERE group_key=?",
                 old, migrated) ||
        !execute(
            "INSERT OR IGNORE INTO dns_endpoint SELECT ?,side,address FROM dns_endpoint WHERE group_key=?",
            old, migrated))
      return false;
    for (const auto &table :
         {QStringLiteral("dns_group"), QStringLiteral("dns_exclusion"), QStringLiteral("dns_endpoint")})
      if (!execute("DELETE FROM " + table + " WHERE group_key=?", old))
        return false;
  }
  return true;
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

QSet<QString> sourceColumns(QSqlDatabase &db, const QString &table) {
  QSet<QString> columns;
  QSqlQuery query(db);
  if (query.exec("PRAGMA persisted.table_info(" + table + ')'))
    while (query.next())
      columns.insert(query.value(1).toString());
  return columns;
}
bool migrateUnversioned(QSqlDatabase &db) {
  QSqlQuery q(db);
  return q.exec("CREATE TABLE IF NOT EXISTS rule (id_rule INTEGER PRIMARY KEY, in_out INTEGER NOT NULL,"
                " ip_src TEXT NOT NULL, ip_dest TEXT NOT NULL, port_src INTEGER NOT NULL, port_dest INTEGER "
                "NOT NULL,"
                " proto INTEGER NOT NULL, action INTEGER NOT NULL, dest_name TEXT, src_name TEXT, priority "
                "INTEGER)") &&
         ensurePriorityColumn(db, "rule") &&
         q.exec("CREATE TABLE IF NOT EXISTS rule_sequence (singleton INTEGER PRIMARY KEY, next_id INTEGER "
                "NOT NULL)") &&
         q.exec("INSERT OR IGNORE INTO rule_sequence SELECT 1, COALESCE(MAX(id_rule),0) + 1 FROM rule") &&
         q.exec("CREATE TABLE IF NOT EXISTS dns_group (group_key TEXT PRIMARY KEY, priority INTEGER)") &&
         ensurePriorityColumn(db, "dns_group") &&
         q.exec("CREATE TABLE IF NOT EXISTS dns_exclusion (group_key TEXT, src TEXT, dst TEXT,"
                " PRIMARY KEY(group_key,src,dst))") &&
         q.exec("CREATE TABLE IF NOT EXISTS dns_endpoint (group_key TEXT, side INTEGER, address TEXT,"
                " PRIMARY KEY(group_key,side,address))") &&
         normalizeSelectorKeys(db) && q.exec("PRAGMA user_version=1");
}
} // namespace

bool supportedSchema(QSqlDatabase &db) { return schemaVersion(db).has_value(); }

bool ensureTables(QSqlDatabase &db) {
  const auto version = schemaVersion(db);
  if (!version || (!*version && !migrateUnversioned(db)))
    return false;
  const bool enabled = db.record("rule").contains("enabled");
  if (*version == currentVersion)
    return enabled;
  QSqlQuery query(db);
  return (enabled ||
          query.exec(
              "ALTER TABLE rule ADD COLUMN enabled INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0,1))")) &&
         query.exec("PRAGMA user_version=2");
}

bool copyPolicy(QSqlDatabase &db, const QString &path) {
  QSqlQuery query(db);
  query.prepare("ATTACH DATABASE ? AS persisted");
  query.addBindValue(QUrl::fromLocalFile(QFileInfo(path).absoluteFilePath()).toString(QUrl::FullyEncoded) +
                     "?mode=ro");
  if (!query.exec() || !db.transaction())
    return false;
  const auto version = schemaVersion(db, path);
  if (!version || !ensureTables(db))
    return false;
  const auto columns =
      QStringLiteral("id_rule,in_out,ip_src,ip_dest,port_src,port_dest,proto,action,dest_name,src_name");
  const auto priority = sourceColumns(db, "rule").contains("priority") ? "priority" : "id_rule";
  const auto enabled = sourceColumns(db, "rule").contains("enabled") ? "enabled" : "1";
  if (!query.exec("INSERT INTO rule(" + columns + ",priority,enabled) SELECT " + columns + ',' + priority +
                  ',' + enabled + " FROM persisted.rule") ||
      !query.exec("UPDATE rule_sequence SET next_id=(SELECT COALESCE(MAX(id_rule),0)+1 FROM rule)"))
    return false;
  if (!sourceColumns(db, "rule_sequence").isEmpty() &&
      !query.exec("UPDATE rule_sequence SET next_id=MAX(next_id, COALESCE((SELECT seq.next_id "
                  "FROM persisted.rule_sequence AS seq WHERE seq.singleton=1),next_id))"))
    return false;
  const auto groups = sourceColumns(db, "dns_group");
  if (!groups.isEmpty() &&
      !query.exec(QString("INSERT INTO dns_group SELECT group_key,%1 FROM persisted.dns_group")
                      .arg(groups.contains("priority") ? "priority" : "NULL")))
    return false;
  if (!sourceColumns(db, "dns_endpoint").isEmpty() &&
      !query.exec("INSERT INTO dns_endpoint SELECT group_key,side,address FROM persisted.dns_endpoint"))
    return false;
  if (!sourceColumns(db, "dns_exclusion").isEmpty() &&
      !query.exec("INSERT INTO dns_exclusion SELECT group_key,src,dst FROM persisted.dns_exclusion"))
    return false;
  return (*version != 0 || normalizeSelectorKeys(db)) && db.commit() &&
         query.exec("DETACH DATABASE persisted");
}
} // namespace sqlite_policy
