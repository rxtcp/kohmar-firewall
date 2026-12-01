/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "../Common/ads_paths.h"
#include "../Common/dbmanager.h"
#include "../Common/netlinkmanager.h"
#include "../Common/packsreceiver.h"
#include "mainwindow.h"
#include <QApplication>
#include <QDir>
#include <QFileInfo>
#include <QIcon>
#include <QStandardPaths>
#include <cstdlib>
#include <cstring>

namespace {
int loadPolicy(int argc, char **argv) {
  QCoreApplication app(argc, argv);
  QCoreApplication::setApplicationName("ADS");
  if (argc > 3) {
    qCritical("Usage: ADS --load-policy [database]");
    return EXIT_FAILURE;
  }
  auto path = argc == 3 ? QString::fromLocal8Bit(argv[2]) : AdsPaths::database();
  if (argc == 2 && !QFileInfo::exists(path))
    path = QDir(QStandardPaths::writableLocation(QStandardPaths::AppDataLocation))
               .filePath("db_firewall.sqlite");

  QList<Rule> rules;
  if (!DbManager::loadBootPolicy(path, rules))
    return EXIT_FAILURE;
  NetLinkManager kernel;
  if (kernel.replaceSavedRules(rules) != NetLinkManager::PolicyResult::Applied) {
    qCritical("The kernel did not confirm the saved firewall policy.");
    return EXIT_FAILURE;
  }
  return EXIT_SUCCESS;
}
}

int main(int argc, char **argv) {
  if (argc > 1 && std::strcmp(argv[1], "--load-policy") == 0)
    return loadPolicy(argc, argv);

  QApplication app(argc, argv);
  QCoreApplication::setApplicationName("ADS");
  if (argc == 3 && std::strcmp(argv[1], "--database") == 0)
    AdsPaths::setDatabase(QFileInfo(QString::fromLocal8Bit(argv[2])).absoluteFilePath());
  QString dataError;
  if (!AdsPaths::initialize(dataError)) {
    qCritical().noquote() << dataError;
    return EXIT_FAILURE;
  }
  app.setWindowIcon(QIcon(AdsPaths::file("icon.png")));

  PacksReceiver receiver;
  receiver.start();
  NetLinkManager kernel;
  MainWindow window(nullptr, &kernel, &receiver);
  window.show();
  return app.exec();
}
