#include "reader.h"
#include "legacy_reader_service.h"
#include "service/DaemonService.h"
#include "../Platform/logging/PrintfLogger.h"
#include "service/SyslogLogger.h"

#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <limits.h>

int reader(int argc, char **argv) {
  const std::string action = argc == 2 ? argv[1] : "daemon";
  if (argc > 2 || (action != "daemon" && action != "console" && action != "stop" && action != "reconfig")) {
    std::cerr << "Usage: reader [daemon|console|stop|reconfig]\n";
    return 2;
  }

  DaemonService daemon;
  daemon.setName("readerd");
  if (action == "stop" || action == "reconfig") {
    try {
      if (action == "stop")
        daemon.stop();
      else
        daemon.sendUserSignalToWorker();
    } catch (const ServiceException &error) {
      std::cout << error.what() << '\n';
      return 1;
    }
    std::cout << (action == "stop" ? "Stop requested" : "Reload requested") << '\n';
    return 0;
  }

  char path[PATH_MAX];
  if (!realpath("readerd.conf", path)) {
    perror("find config path");
    return 1;
  }
  LegacyReaderSession session(path);
  std::cout << "Config reading..." << std::endl;
  if (session.reload() != 0) {
    std::cerr << "Invalid readerd.conf\n";
    return 1;
  }
  if (action == "console") {
    PrintfLogger console;
    session.logger = &console;
    if (session.start() != 0) {
      session.logger = nullptr;
      return 1;
    }
    int input;
    std::cin >> input;
    session.stop();
    session.logger = nullptr;
    return 0;
  }

  SyslogLogger service;
  service.setName("readerd");
  session.logger = &service;
  daemon.setLogger(&service);
  try {
    daemon.setup();
    return daemon.startWithMonitoring([&session] { return session.start(); },
                                      [&session] { return session.stop(); },
                                      [&session] { return session.reload(); });
  } catch (const ServiceException &error) {
    std::cerr << error.what() << '\n';
    return 1;
  }
}
