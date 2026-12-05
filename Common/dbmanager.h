/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef DBMANAGER_H
#define DBMANAGER_H

#include "QtSql"
#include "adressresolver.h"
#include "netlinkmanager.h"
#include "structs.h"

#include <optional>

class DbManager {
public:
  struct PolicySnapshot {
    QList<Rule> rules;
    bool loaded = false;
    std::optional<NetLinkManager::PolicyResult> publication;
  };

  DbManager();
  static bool addToDb(Rule *rule);
  static bool addRules(const QList<Rule *> &rules, NetLinkManager *kernel, bool *pending = nullptr);
  static bool updateInDb(Rule *rule, NetLinkManager *kernel = nullptr, bool *pending = nullptr);
  static bool removeFromDb(int id, NetLinkManager *kernel = nullptr, bool *pending = nullptr);
  static bool removeFromDb(const Rule &rule, NetLinkManager *kernel, bool *pending);
  static QList<Rule *> *getRulesFromDb(bool *success = nullptr, bool refreshNames = true,
                                      bool includeInactive = false);
  static bool loadBootPolicy(const QString &path, QList<Rule> &rules, bool refreshNames = false);
  static PolicySnapshot synchronizePolicy(NetLinkManager *kernel, bool refreshNames);
};

#endif // DBMANAGER_H
