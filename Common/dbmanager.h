/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef DBMANAGER_H
#define DBMANAGER_H

#include "QtSql"
#include "adressresolver.h"
#include "structs.h"

class NetLinkManager;

class DbManager {
public:
  struct PolicySnapshot {
    QList<Rule> rules;
    bool loaded = false;
    bool applied = false;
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
