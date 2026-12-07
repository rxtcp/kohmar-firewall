#ifndef ADS_SERVICE_PID_FILES_H
#define ADS_SERVICE_PID_FILES_H

#include <map>
#include <string>

class ServicePidFiles {
public:
  static ServicePidFiles &instance();
  ServicePidFiles(const ServicePidFiles &) = delete;
  ServicePidFiles &operator=(const ServicePidFiles &) = delete;

  bool checkRunningAndSavePID(std::string processName);
  void releasePID(const std::string &processName);
  int findPID(const std::string &processName);
  void signalProcess(const std::string &processName, int signal);

private:
  ServicePidFiles() = default;
  ~ServicePidFiles();

  std::map<std::string, int> pidLocks;
};

#endif
