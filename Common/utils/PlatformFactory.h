#ifndef PLATFORMFACTORY_H_
#define PLATFORMFACTORY_H_

#include <map>
#include <string>

#include "LowLevelSocket.h"
#include "LowLevelThread.h"

#include "Semaphore.h"
#include "Service.h"

/*
 * Singleton class to provide plarform-dependent actions
 * Works as a factory to create current platform subclasses of abstract classes
 */
class PlatformFactory {
public:
  // factory for creating threads
  LowLevelThread *createLowLevelThread();
  // factory for creating sockets
  LowLevelSocket *createLowLevelSocket();

  // singleton with lazy init
  static PlatformFactory *getInstance() {
    static PlatformFactory instance;
    return &instance;
  }
  // checks if the process is already running
  bool checkRunningAndSavePID(std::string processName);
  void releasePID(const std::string &processName);
  int findPID(std::string processName);
  void signalProcess(const std::string &processName, int signal);

  // factory for creating a service
  Service *createService();
  // factory for creating a semaphore
  Semaphore *createSemaphore();

private:
  PlatformFactory();

  std::string calculateFilenameToStorePID(std::string processName);
  std::map<std::string, int> pidLocks;

  virtual ~PlatformFactory();
};

#endif /* PLATFORMFACTORY_H_ */
