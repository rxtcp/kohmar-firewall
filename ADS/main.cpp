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
#include <QFileInfo>
#include <QLockFile>
#include <QIcon>
#include <cstdlib>
#include <cstring>

namespace {
int loadPolicy(int argc, char **argv, bool validateOnly) {
  QCoreApplication app(argc, argv);
  QCoreApplication::setApplicationName("ADS");
  if (argc > 3 || (validateOnly && argc != 3)) {
    qCritical("Usage: ADS --load-policy [database] or ADS --check-policy database");
    return EXIT_FAILURE;
  }
  const auto path = argc == 3 ? QString::fromLocal8Bit(argv[2]) : AdsPaths::defaultDatabase();

  QLockFile writer(QFileInfo(path).absoluteFilePath() + ".policy.lock");
  if (!validateOnly && !writer.tryLock(0) &&
      (QFileInfo(path).isWritable() || writer.error() != QLockFile::PermissionError)) {
    qCritical("Cannot lock the saved firewall policy.");
    return EXIT_FAILURE;
  }
  QList<Rule> rules;
  if (!DbManager::loadBootPolicy(path, rules, true))
    return EXIT_FAILURE;
  if (validateOnly)
    return EXIT_SUCCESS;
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
    return loadPolicy(argc, argv, false);
  if (argc > 1 && std::strcmp(argv[1], "--check-policy") == 0)
    return loadPolicy(argc, argv, true);

  const bool explicitDatabase = argc > 1 && std::strcmp(argv[1], "--database") == 0;
  if (explicitDatabase && argc != 3) {
    qCritical("Usage: ADS --database database");
    return EXIT_FAILURE;
  }
  const auto database = explicitDatabase ? QFileInfo(QString::fromLocal8Bit(argv[2])).absoluteFilePath() : QString{};

  QApplication app(argc, argv);
  QCoreApplication::setApplicationName("ADS");
  if (explicitDatabase) {
    QList<Rule> rules;
    if (!DbManager::loadBootPolicy(database, rules))
      return EXIT_FAILURE;
    AdsPaths::setDatabase(database);
  }
  QString dataError;
  if (!AdsPaths::initialize(dataError)) {
    qCritical().noquote() << dataError;
    return EXIT_FAILURE;
  }
  app.setWindowIcon(QIcon(AdsPaths::file("icon.png")));

  PacksReceiver receiver;
  receiver.start();
  NetLinkManager kernel;
  MainWindow window(nullptr, &kernel, receiver);
  window.show();
  return app.exec();
}
