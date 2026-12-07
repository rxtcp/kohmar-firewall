#include "PlatformFactory.h"

#include "../../LegacyReader/service/DaemonService.h"
#include "../../LegacyReader/threading/PosixThread.h"
#include "sockets/UnixLowLevelSocket.h"
#include "sockets/UnixSemaphore.h"

PlatformFactory::PlatformFactory() = default;
PlatformFactory::~PlatformFactory() = default;

/*
 * factory to create new lowlevel thread
 */
LowLevelThread *PlatformFactory::createLowLevelThread() {

#if defined(__GNUC__) && defined(__unix__)
  return new PosixThread();
#elif defined(WIN32)
  // return something else
#endif
}

/*
 * factory to create low level socket
 */
LowLevelSocket *PlatformFactory::createLowLevelSocket() {

#if defined(__GNUC__) && defined(__unix__)
  return new UnixLowLevelSocket();
#elif defined(WIN32)
  // return something else
#endif
}
/*
 * factory to create semaphore
 */

Semaphore *PlatformFactory::createSemaphore() {

#if defined(__GNUC__) && defined(__unix__)

  return new UnixSemaphore();

#elif defined(WIN32)
  // return something else
#endif
}

/*
 *  create a platform specific background service - for *nix it is a daemon
 */
Service *PlatformFactory::createService() {

#if defined(__GNUC__) && defined(__unix__)

  return new DaemonService();

#elif defined(WIN32)
  // need to implement someday
  return NULL;
#endif
}
