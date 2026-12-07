#ifndef ADS_SQLITE_POLICY_SCHEMA_H
#define ADS_SQLITE_POLICY_SCHEMA_H

#include <QSqlDatabase>
#include <QString>

namespace sqlite_policy {
class Connection {
public:
  enum class Mode { ReadWrite, ReadOnly, Uri };

  explicit Connection(const QString &path, Mode mode = Mode::ReadWrite);
  Connection(const Connection &) = delete;
  Connection &operator=(const Connection &) = delete;
  ~Connection();

  QSqlDatabase &database() { return db; }

private:
  const QString name;
  QSqlDatabase db;
};

// The caller owns the transaction for schema preparation.
bool ensureTables(QSqlDatabase &db);
bool supportedSchema(QSqlDatabase &db);
// Copy the saved policy into an in-memory connection with URI support.
bool copyPolicy(QSqlDatabase &db, const QString &path);
} // namespace sqlite_policy

#endif
