#ifndef DAEMONSERVICE_H_
#define DAEMONSERVICE_H_

#include "Logger.h"
#include "Service.h"

class DaemonService : public Service {
public:
  void setLogger(Logger *value) { logger = value; }
  void setup() override;
  void stop() override;
  void stopWorker();
  void sendUserSignalToWorker();
  int startWithMonitoring(int (*startWork)(), int (*stopWork)(), int (*reloadConfig)());
  ~DaemonService() override;

private:
  int runWorker(int (*startWork)(), int (*stopWork)(), int (*reloadConfig)());
  void notifyStartup(bool started);
  void log(const std::string &message);

  Logger *logger = nullptr;
  int startupFd = -1;
  bool ownsMonitorPid = false;
};

#endif
