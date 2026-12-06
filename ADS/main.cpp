/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "../Common/ads_paths.h"
#include "../Runtime/compose.h"
#include "mainwindow.h"
#include "policy_cli.h"
#include <QApplication>
#include <QDebug>
#include <QFileInfo>
#include <QIcon>
#include <cstdlib>
#include <cstring>

int main(int argc, char **argv) {
  if (const auto status = runPolicyCommand(argc, argv))
    return *status;

  const bool explicitDatabase = argc > 1 && std::strcmp(argv[1], "--database") == 0;
  if (explicitDatabase && argc != 3) {
    qCritical("Usage: ADS --database database");
    return EXIT_FAILURE;
  }
  const auto database = explicitDatabase ? QFileInfo(QString::fromLocal8Bit(argv[2])).absoluteFilePath() : QString{};

  QApplication app(argc, argv);
  QCoreApplication::setApplicationName("ADS");
  if (explicitDatabase) {
    if (!validatePolicyFile(database, false))
      return EXIT_FAILURE;
    AdsPaths::setDatabase(database);
  }
  QString dataError;
  if (!AdsPaths::initialize(dataError)) {
    qCritical().noquote() << dataError;
    return EXIT_FAILURE;
  }
  app.setWindowIcon(QIcon(AdsPaths::file("icon.png")));

  auto application = createAdsApplication();
  application->startCapture();
  int status;
  {
    MainWindow window(nullptr, *application);
    application->startMonitoring();
    window.show();
    status = app.exec();
  }
  application->stop();
  return status;
}
