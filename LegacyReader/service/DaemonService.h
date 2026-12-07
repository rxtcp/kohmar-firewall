#ifndef DAEMONSERVICE_H_
#define DAEMONSERVICE_H_

#include "../../Platform/logging/Logger.h"
#include "Service.h"

#include <functional>

class DaemonService : public Service {
public:
  using Work = std::function<int()>;

  void setLogger(Logger *value) { logger = value; }
  void setup() override;
  void stop() override;
  void stopWorker();
  void sendUserSignalToWorker();
  int startWithMonitoring(const Work &startWork, const Work &stopWork, const Work &reloadConfig);
  ~DaemonService() override;

private:
  int runWorker(const Work &startWork, const Work &stopWork, const Work &reloadConfig);
  void notifyStartup(bool started);
  void log(const std::string &message);

  Logger *logger = nullptr;
  int startupFd = -1;
  bool ownsMonitorPid = false;
};

#endif
