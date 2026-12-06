/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef DBMANAGER_H
#define DBMANAGER_H

#include "../Policy/application/policy_ports.h"
#include "sqlite_rule_row.h"

#include <QLockFile>
#include <memory>
#include <optional>

class DbManager {
public:
  using Change = policy::SavedRuleChange;

  class CommittedChange {
  public:
    CommittedChange(CommittedChange &&) noexcept;
    ~CommittedChange();
    const policy::SavedPolicy &snapshot() const { return saved; }
    QList<SqliteRuleRow> takeRows();
    bool restore();

  private:
    friend class DbManager;
    struct Write;
    CommittedChange(std::unique_ptr<Write> write, policy::SavedPolicy saved, QList<SqliteRuleRow> rows);

    std::unique_ptr<Write> write;
    policy::SavedPolicy saved;
    QList<SqliteRuleRow> rows;
  };

  struct StoredPolicy {
    QList<SqliteRuleRow> rows;
    policy::SavedPolicy snapshot;
    std::unique_ptr<QLockFile> writer;
  };

  // The committed change keeps the writer lock through publication and any restore.
  using Commit = std::variant<CommittedChange, policy::RuleChangeError>;
  static QString databaseIdentity(const QString &path);
  static bool initializePolicy(const QString &path);
  static Commit commitChange(Change action, const QList<SqliteRuleRow> &rules, bool keepPrevious,
                             const QString &database = {});
  static std::optional<StoredPolicy> readSavedPolicy(const PolicyNameResolver::Refresh &refresh,
                                                     bool includeInactive = true,
                                                     const QString &database = {});
  static std::optional<StoredPolicy> readBootPolicy(const QString &path,
                                                    const PolicyNameResolver::Refresh &refresh);
};

#endif // DBMANAGER_H
