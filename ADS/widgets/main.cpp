/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "../../Runtime/data/ads_paths.h"
#include "../../Runtime/compose.h"
#include "mainwindow.h"
#include "experiments/experiments_window.h"
#include "../cli/policy_cli.h"
#include <QApplication>
#include <QDebug>
#include <QFile>
#include <QFileInfo>
#include <QIcon>
#include <QLabel>
#include <QResource>
#include <QSocketNotifier>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <sys/signalfd.h>
#include <unistd.h>

int main(int argc, char **argv) {
  if (const auto status = runPolicyCommand(argc, argv))
    return *status;

  const bool explicitDatabase = argc > 1 && std::strcmp(argv[1], "--database") == 0;
  const bool experimentsOnly = argc > 1 && std::strcmp(argv[1], "--experiments") == 0;
  if (explicitDatabase && argc != 3) {
    qCritical("Usage: ADS --database database");
    return EXIT_FAILURE;
  }
  const auto database = explicitDatabase ? QFileInfo(QString::fromLocal8Bit(argv[2])).absoluteFilePath() : QString{};

  // Block shutdown signals before Qt and ADS create worker threads.
  sigset_t shutdownSignals;
  sigemptyset(&shutdownSignals);
  sigaddset(&shutdownSignals, SIGTERM);
  if (sigprocmask(SIG_BLOCK, &shutdownSignals, nullptr) < 0) {
    qErrnoWarning("Cannot block ADS shutdown signal");
    return EXIT_FAILURE;
  }

  QApplication app(argc, argv);
  const int shutdownFd = signalfd(-1, &shutdownSignals, SFD_CLOEXEC | SFD_NONBLOCK);
  if (shutdownFd < 0) {
    qErrnoWarning("Cannot open ADS shutdown signal descriptor");
    return EXIT_FAILURE;
  }
  QFile shutdownFile;
  if (!shutdownFile.open(shutdownFd, QIODevice::ReadOnly, QFileDevice::AutoCloseHandle)) {
    qCritical().noquote() << "Cannot monitor ADS shutdown signal:" << shutdownFile.errorString();
    close(shutdownFd);
    return EXIT_FAILURE;
  }
  QSocketNotifier shutdownNotifier(shutdownFd, QSocketNotifier::Read);
  QObject::connect(&shutdownNotifier, &QSocketNotifier::activated, &app, [&] {
    shutdownNotifier.setEnabled(false);
    app.quit();
  });

  QCoreApplication::setApplicationName("ADS");
  if (experimentsOnly) {
    Q_INIT_RESOURCE(ads);
    app.setWindowIcon(QIcon(QStringLiteral(":/ads/icon.png")));
    experiments::ExperimentsWindow experiments;
    experiments.show();
    return app.exec();
  }
  if (explicitDatabase && !validatePolicyFile(database, false))
    return EXIT_FAILURE;
  AdsPaths paths;
  QString dataError;
  if (!paths.initialize(dataError)) {
    qCritical().noquote() << dataError;
    return EXIT_FAILURE;
  }
  Q_INIT_RESOURCE(ads);
  const auto iconOverride = paths.file("icon.png");
  app.setWindowIcon(QIcon(QFile::exists(iconOverride) ? iconOverride : QStringLiteral(":/ads/icon.png")));

  std::unique_ptr<AdsApplication> application;
  std::unique_ptr<MainWindow> window;
  QLabel initializing(QObject::tr("Loading detection models."), nullptr, Qt::Window);
  initializing.setWindowTitle("ADS");
  initializing.setMinimumSize(320, 80);
  initializing.setAlignment(Qt::AlignCenter);
  initializing.show();
  BackgroundTask startup;
  startup.start(
      &initializing,
      [thread = app.thread(), paths, policyDatabase = explicitDatabase ? database : paths.database()] {
        return prepareAdsApplication(*thread, paths, policyDatabase);
      },
      [&](std::optional<AdsApplicationFactory> factory) {
        if (!factory) {
          initializing.setText(QObject::tr("Could not initialize the detection models."));
          return;
        }
        application = (*factory)();
        application->startCapture();
        window = std::make_unique<MainWindow>(nullptr, *application);
        application->startMonitoring();
        window->show();
        initializing.hide();
      });
  const int status = app.exec();
  startup.wait();
  window.reset();
  if (application)
    application->stop();
  return status;
}
