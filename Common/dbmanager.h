/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef DBMANAGER_H
#define DBMANAGER_H

#include "../Policy/domain/saved_policy.h"
#include "QtSql"
#include "structs.h"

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
    QList<Rule> takeRows();
    bool restore();

  private:
    friend class DbManager;
    struct Write;
    CommittedChange(std::unique_ptr<Write> write, policy::SavedPolicy saved, QList<Rule> rows);

    std::unique_ptr<Write> write;
    policy::SavedPolicy saved;
    QList<Rule> rows;
  };

  struct StoredPolicy {
    QList<Rule> rows;
    policy::SavedPolicy snapshot;
    std::unique_ptr<QLockFile> writer;
  };

  // The committed change keeps the writer lock through publication and any restore.
  static std::optional<CommittedChange> commitChange(Change action, const QList<Rule> &rules,
                                                     bool keepPrevious);
  static bool addToDb(Rule *rule);
  static bool addRules(const QList<Rule *> &rules);
  static bool updateInDb(Rule *rule);
  static bool removeFromDb(int id);
  static QList<Rule *> *getRulesFromDb(bool *success = nullptr, bool refreshNames = true,
                                      bool includeInactive = false);
  static std::optional<StoredPolicy> readSavedPolicy(bool refreshNames, bool includeInactive = true);
  static std::optional<StoredPolicy> readBootPolicy(const QString &path, bool refreshNames);
  static bool loadBootPolicy(const QString &path, QList<Rule> &rules, bool refreshNames = false);
};

#endif // DBMANAGER_H
