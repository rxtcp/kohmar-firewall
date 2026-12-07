

#ifndef SOCKETSIGNAL_H_
#define SOCKETSIGNAL_H_

#include "UnixLowLevelSocket.h"
#include "Signal.h"
#include <memory>
#include <string>
#include <sys/types.h>

/* Class that represents a realization of abstract class Signal by using unix
 * sockets  */
class SocketSignal : public Signal {
public:
  SocketSignal(std::string name, bool role);
  void signal();
  void wait();
  virtual ~SocketSignal();

private:
  std::string path;
  std::unique_ptr<UnixLowLevelSocket> socket;
  dev_t device = 0;
  ino_t inode = 0;
};

#endif /* SOCKETSIGNAL_H_ */
