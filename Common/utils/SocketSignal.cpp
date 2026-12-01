#include "SocketSignal.h"
#include "PlatformFactory.h"

#include <iostream>
#include <stdio.h>
#include <unistd.h>

/* Constructor of SocketSignal. Creates new SocketSignal and sets
 * its name that will be used as part of the name of the socket and
 * the role (waiter or sender)
 * */
SocketSignal::SocketSignal(std::string name, bool role) : Signal(name, role) {

  if (role == ROLE_WAITER) {
    // if the role is waiter - create new socket from factory,set params and do
    // listening
    socket.reset(PlatformFactory::getInstance()->createLowLevelSocket());
    socket->initialize(LowLevelSocket::AF_UNIX_, LowLevelSocket::SOCK_STREAM_,
                       0);
    socket->setReuse(true);
    // name is used for create path to socket map in filesystem
    socket->bindAndListen("/tmp/signal_" + name, 0, LowLevelSocket::AF_UNIX_,
                          10);
  }
}
/* Make a signal to asleep waitor  */
void SocketSignal::signal() {
  try {
    // for each signaling create new socket. its reuse is a problem
    std::unique_ptr<LowLevelSocket> socket(PlatformFactory::getInstance()->createLowLevelSocket());
    socket->initialize(LowLevelSocket::AF_UNIX_, LowLevelSocket::SOCK_STREAM_,
                       0);
    socket->setReuse(true);
    // connect makes waitor asleep
    socket->connect(std::string("/tmp/signal_" + name), 0,
                    LowLevelSocket::AF_UNIX_);

  } catch (SocketException &e) {
    std::cout << "signal_signal" << e.what() << std::endl;
    perror("signal");
  }
}

/* Wait for signal = waiting for accepting connection  */
void SocketSignal::wait() {
  try {
    // accept new connection
    if (socket) {
      std::unique_ptr<LowLevelSocket> accepted(socket->accept());
    }

  } catch (SocketException &e) {
    std::cout << "signal_wait:" << e.what() << std::endl;
    perror("wait");
  }
}

SocketSignal::~SocketSignal() {
  if (role == ROLE_WAITER) ::unlink(("/tmp/signal_" + name).c_str());
}
