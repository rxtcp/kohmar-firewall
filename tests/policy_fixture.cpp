#include "policy_fixture.h"
#include "Policy/adapters/sqlite/dbmanager.h"
#include "Policy/adapters/dns/dns_resolver.h"
#include "Policy/adapters/dns/policy_name_resolver.h"
#include "KernelAbi/ads_abi.h"

#include <QDir>
#include <QFile>
#include <QtSql>

namespace ads_test {
QList<QHostAddress> rotatingAddresses;
QList<QHostAddress> secondHostAddresses;
bool temporaryDnsFailure = false;
std::function<void()> observeRotatingLookup;
} // namespace ads_test

using namespace ads_test;

// Name the linker wrappers explicitly while retaining the C++ calling convention.
DnsResolver::Lookup lookupNormally(QString host,
                                   int milliseconds) asm("__real__ZN11DnsResolver6lookupE7QStringi");
DnsResolver::Lookup lookupForTest(QString host,
                                  int milliseconds) asm("__wrap__ZN11DnsResolver6lookupE7QStringi");

DnsResolver::Lookup lookupForTest(QString host, int milliseconds) {
    if (host == "rotating.test") {
        if (observeRotatingLookup)
            observeRotatingLookup();
        if (temporaryDnsFailure)
            return {};
        return {rotatingAddresses};
    }
    if (host == "second.test")
        return {secondHostAddresses};
    if (host == "alias.test")
        return {QList<QHostAddress>{QHostAddress("192.0.2.90"), QHostAddress("192.0.2.92")}};
    if (host == "source.test")
        return {QList<QHostAddress>{QHostAddress("192.0.2.90"), QHostAddress("192.0.2.91")}};
    if (host == "destination.test")
        return {QList<QHostAddress>{QHostAddress("198.51.100.90"), QHostAddress("198.51.100.91")}};
    if (host == "unresolved.test")
        return {QList<QHostAddress>{}};
    if (host == "temporary.test" || host == "ya.ru")
        return {};
    return lookupNormally(host, milliseconds);
}

namespace ads_test {
SqliteRuleRow exampleRule() { return SqliteRuleRow{0, 1, "192.0.2.12", "-", 80, -1, 1, _DROP, "-", "-"}; }

bool copyDatabaseFixture() {
    return QDir().mkpath("../Common") &&
           QFile::copy(QStringLiteral(KOHMAR_SOURCE_DIR "/ADS/assets/db_firewall.sqlite"),
                       "../Common/db_firewall.sqlite");
}

bool executeSql(const QString &path, const QStringList &statements) {
    const QString name = "test-database-setup";
    bool ok;
    {
        auto db = QSqlDatabase::addDatabase("QSQLITE", name);
        db.setDatabaseName(path);
        db.setConnectOptions("QSQLITE_BUSY_TIMEOUT=0");
        ok = db.open();
        for (const auto &statement : statements)
            ok = ok && QSqlQuery(db).exec(statement);
    }
    QSqlDatabase::removeDatabase(name);
    return ok;
}

namespace {
PolicyNameResolver::Refresh refreshNames(bool needed) {
    if (!needed)
        return {};
    return [](const QStringList &names) { return systemNameResolver().resolveNames(names); };
}
} // namespace

bool insertRule(SqliteRuleRow &row) { return insertRules({row}); }

bool insertRules(std::initializer_list<std::reference_wrapper<SqliteRuleRow>> rows) {
    if (!rows.size())
        return DbManager::readSavedPolicy({}, false).has_value();
    QList<SqliteRuleRow> input;
    for (const auto &row : rows)
        input.append(row.get());
    auto result = DbManager::commitChange(DbManager::Change::Add, input, false);
    auto *change = std::get_if<DbManager::CommittedChange>(&result);
    if (!change)
        return false;
    auto saved = change->takeRows();
    if (static_cast<std::size_t>(saved.size()) != rows.size())
        return false;
    for (const auto &row : rows)
        row.get() = saved.takeFirst();
    return true;
}

bool modifyRule(SqliteRuleRow &row) {
    auto result = DbManager::commitChange(DbManager::Change::Edit, {row}, false);
    auto *change = std::get_if<DbManager::CommittedChange>(&result);
    if (!change)
        return false;
    row = change->takeRows().first();
    return true;
}

bool eraseRule(int id) {
    SqliteRuleRow row{};
    row.id_rule = id;
    return std::holds_alternative<DbManager::CommittedChange>(
        DbManager::commitChange(DbManager::Change::Remove, {row}, false));
}

QList<SqliteRuleRow> readPolicyRows(bool *success, bool resolveNames, bool includeInactive) {
    auto saved = DbManager::readSavedPolicy(refreshNames(resolveNames), includeInactive);
    if (success)
        *success = saved.has_value();
    return saved ? std::move(saved->rows) : QList<SqliteRuleRow>{};
}

bool readBootRows(const QString &path, QList<SqliteRuleRow> &rows, bool resolveNames) {
    auto saved = DbManager::readBootPolicy(path, refreshNames(resolveNames));
    if (!saved)
        return false;
    rows = std::move(saved->rows);
    return true;
}

} // namespace ads_test
