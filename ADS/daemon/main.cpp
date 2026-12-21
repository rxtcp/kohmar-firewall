#include "device_client.h"

#include "../../Platform/qt/background_task.h"
#include "../../Runtime/compose.h"
#include "../../Runtime/data/ads_paths.h"

#include <QCommandLineParser>
#include <QCoreApplication>
#include <QDebug>
#include <QFile>
#include <QFileInfo>
#include <QSocketNotifier>

#include <csignal>
#include <cstdlib>
#include <sys/signalfd.h>
#include <unistd.h>

int main(int argc, char **argv) {
  // Workers inherit the blocked mask. The application thread handles termination.
  sigset_t signalsToWatch;
  sigemptyset(&signalsToWatch);
  sigaddset(&signalsToWatch, SIGTERM);
  sigaddset(&signalsToWatch, SIGINT);
  if (sigprocmask(SIG_BLOCK, &signalsToWatch, nullptr) < 0) {
    qErrnoWarning("Cannot block adsd shutdown signals");
    return EXIT_FAILURE;
  }

  QCoreApplication app(argc, argv);
  QCoreApplication::setApplicationName("ADS"); // Keep existing QStandardPaths data.
  QCommandLineParser parser;
  parser.setApplicationDescription("ADS capture and automatic policy service");
  parser.addHelpOption();
  const QCommandLineOption databaseOption("database", "Use the specified policy database.", "database");
  parser.addOption(databaseOption);
  const QCommandLineOption deviceOption("device-config", "Enable HTTPS device exchange with this JSON file.",
                                        "file");
  parser.addOption(deviceOption);
  const QCommandLineOption stopRequest("stop-request", "Launcher stop request file.", "path");
  const QCommandLineOption resumeId("resume-id", "Command handed off by the launcher.", "uuid");
  parser.addOption(stopRequest);
  parser.addOption(resumeId);
  parser.process(app);
  if (!parser.positionalArguments().isEmpty() ||
      (parser.isSet(databaseOption) && parser.value(databaseOption).isEmpty()))
    parser.showHelp(EXIT_FAILURE);

  const int shutdownFd = signalfd(-1, &signalsToWatch, SFD_CLOEXEC | SFD_NONBLOCK);
  if (shutdownFd < 0) {
    qErrnoWarning("Cannot open adsd shutdown signal descriptor");
    return EXIT_FAILURE;
  }
  QFile shutdownFile;
  if (!shutdownFile.open(shutdownFd, QIODevice::ReadOnly, QFileDevice::AutoCloseHandle)) {
    qCritical().noquote() << "Cannot monitor adsd shutdown signals:" << shutdownFile.errorString();
    close(shutdownFd);
    return EXIT_FAILURE;
  }
  QSocketNotifier shutdownNotifier(shutdownFd, QSocketNotifier::Read);
  QObject::connect(&shutdownNotifier, &QSocketNotifier::activated, &app, [&] {
    shutdownNotifier.setEnabled(false);
    app.quit();
  });

  AdsPaths paths;
  QString error;
  if (!paths.initialize(error)) {
    qCritical().noquote() << error;
    return EXIT_FAILURE;
  }
  const bool explicitDatabase = parser.isSet(databaseOption);
  const auto database =
      explicitDatabase ? QFileInfo(parser.value(databaseOption)).absoluteFilePath() : paths.database();

  std::optional<device::Connection> connection;
  if (parser.isSet(deviceOption)) {
    connection = device::Connection::read(parser.value(deviceOption), error);
    if (!connection)
      qWarning().noquote() << "adsd web exchange disabled:" << error;
  }

  std::unique_ptr<AdsApplication> application;
  std::unique_ptr<device::Client> client;
  BackgroundTask startup;
  startup.start(
      &app,
      [thread = app.thread(), paths, database, explicitDatabase]() -> AdsApplicationFactory {
        if (explicitDatabase && !validatePolicyFile(database, false))
          return {};
        return prepareAdsApplication(*thread, paths, database);
      },
      [&](std::optional<AdsApplicationFactory> factory) {
        if (!factory || !*factory || !(application = (*factory)())) {
          qCritical().noquote() << "adsd could not initialize with policy database" << database;
          app.exit(EXIT_FAILURE);
          return;
        }
        QObject::connect(application.get(), &AdsApplication::captureFailed, &app,
                         [](const auto &message) { qWarning().noquote() << "adsd capture:" << message; });
        QObject::connect(application.get(), &AdsApplication::captureRecovered, &app,
                         [] { qInfo("adsd capture active"); });
        if (connection)
          client = std::make_unique<device::Client>(
              *application, *connection, paths.file("web-commands-" + connection->id + ".json"),
              device::Lifecycle{parser.value(stopRequest), parser.value(resumeId)});
        application->startCapture();
        application->startMonitoring();
        application->synchronizePolicy(true);
        if (client)
          client->start();
        qInfo().noquote() << "adsd started with policy database" << database;
      });
  const int status = app.exec();
  client.reset();
  startup.wait();
  if (application) {
    const auto capture = application->captureStatistics();
    qInfo().noquote().nospace() << "adsd capture summary captured=" << capture.capturedPackets
                                << " processed=" << capture.processedPackets
                                << " kernel_losses=" << capture.kernelCaptureLosses
                                << " ring_losses=" << capture.ringSlotsSkipped
                                << " capture_queue_losses=" << capture.captureQueueLosses
                                << " score_queue_losses=" << capture.scoreQueueLosses;
    application->stop();
  }
  qInfo("adsd stopped");
  return status;
}
