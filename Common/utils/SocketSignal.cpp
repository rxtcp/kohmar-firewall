#include "SocketSignal.h"

#include <cerrno>
#include <iostream>
#include <sys/stat.h>
#include <unistd.h>

namespace {
constexpr char signalByte = '\x01';

std::string signalPath(const std::string &name) {
  if (name.empty() || name == "." || name == ".." || name.find('/') != std::string::npos)
    throw SocketException("invalid signal name");
  const auto directory = "/tmp/kohmar-signals-" + std::to_string(geteuid());
  if (mkdir(directory.c_str(), 0700) < 0 && errno != EEXIST)
    throw SocketException("cannot create signal directory");
  struct stat status{};
  if (lstat(directory.c_str(), &status) < 0 || !S_ISDIR(status.st_mode) ||
      status.st_uid != geteuid() || (status.st_mode & 077))
    throw SocketException("invalid signal directory");
  return directory + "/" + name;
}
}

SocketSignal::SocketSignal(std::string name, bool role)
    : Signal(name, role), path(signalPath(name)) {
  if (role == ROLE_WAITER) {
    socket = std::make_unique<UnixLowLevelSocket>();
    socket->initialize(LowLevelSocket::AF_UNIX_, LowLevelSocket::SOCK_STREAM_, 0);
    socket->bindAndListen(path, 0, LowLevelSocket::AF_UNIX_, 10);
    struct stat bound{};
    if (lstat(path.c_str(), &bound) < 0 || !S_ISSOCK(bound.st_mode))
      throw SocketException("cannot identify the signal socket");
    device = bound.st_dev;
    inode = bound.st_ino;
  }
}

void SocketSignal::signal() {
  try {
    UnixLowLevelSocket connection;
    connection.initialize(LowLevelSocket::AF_UNIX_, LowLevelSocket::SOCK_STREAM_, 0);
    connection.connect(path, 0, LowLevelSocket::AF_UNIX_);
    if (!connection.peerIsSameUser())
      throw SocketException("unexpected signal receiver");
    connection.send(&signalByte, 1);
  } catch (const SocketException &error) {
    std::cerr << "SocketSignal: " << error.what() << '\n';
  }
}

void SocketSignal::wait() {
  if (!socket)
    return;
  try {
    for (;;) {
      std::unique_ptr<UnixLowLevelSocket> accepted(socket->accept());
      if (!accepted->peerIsSameUser())
        continue;
      char byte = 0;
      try {
        accepted->setReceiveTimeout(100);
        if (accepted->receive(&byte, 1) == 1 && byte == signalByte)
          return;
      } catch (const SocketException &) {
        // A peer may disconnect without delivering a signal.
      }
    }
  } catch (const SocketException &error) {
    std::cerr << "SocketSignal: " << error.what() << '\n';
  }
}

SocketSignal::~SocketSignal() {
  struct stat current{};
  if (socket && lstat(path.c_str(), &current) == 0 && S_ISSOCK(current.st_mode) &&
      current.st_dev == device && current.st_ino == inode)
    unlink(path.c_str());
}
