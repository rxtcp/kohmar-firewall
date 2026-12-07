#ifndef PLATFORMFACTORY_H_
#define PLATFORMFACTORY_H_

#include "sockets/LowLevelSocket.h"
#include "../../LegacyReader/threading/LowLevelThread.h"

#include "sockets/Semaphore.h"
#include "../../LegacyReader/service/Service.h"

/*
 * Singleton factory for platform-dependent resources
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
  // factory for creating a service
  Service *createService();
  // factory for creating a semaphore
  Semaphore *createSemaphore();

private:
  PlatformFactory();

  virtual ~PlatformFactory();
};

#endif /* PLATFORMFACTORY_H_ */
