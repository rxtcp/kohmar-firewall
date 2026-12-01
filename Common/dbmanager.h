/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef DBMANAGER_H
#define DBMANAGER_H

#ifndef ADS_DAEMON
#include <QMessageBox>
#endif // ADS_DAEMON

#include "QtSql"
#include "adressresolver.h"
#include "structs.h"

class NetLinkManager;

class DbManager {
public:
  DbManager();
  static bool addToDb(Rule *rule);
  static bool addRules(const QList<Rule *> &rules, NetLinkManager *kernel);
  static bool updateInDb(Rule *rule, NetLinkManager *kernel = nullptr);
  static bool removeFromDb(int id, NetLinkManager *kernel = nullptr);
  static QList<Rule *> *getRulesFromDb(bool *success = nullptr);
};

#endif // DBMANAGER_H
