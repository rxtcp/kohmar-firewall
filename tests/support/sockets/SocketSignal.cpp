#include "SocketSignal.h"

#include <cerrno>
#include <fcntl.h>
#include <sys/file.h>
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

class SignalDirectoryLock {
public:
  explicit SignalDirectoryLock(const std::string &path)
      : descriptor(open(path.substr(0, path.find_last_of('/')).c_str(),
                        O_DIRECTORY | O_RDONLY | O_NOFOLLOW | O_CLOEXEC)) {
    if (descriptor < 0)
      throw SocketException("open signal directory", errno);
    int result;
    do {
      result = flock(descriptor, LOCK_EX);
    } while (result < 0 && errno == EINTR);
    if (result < 0) {
      const int error = errno;
      close(descriptor);
      throw SocketException("lock signal directory", error);
    }
  }
  ~SignalDirectoryLock() { close(descriptor); }

  SignalDirectoryLock(const SignalDirectoryLock &) = delete;
  SignalDirectoryLock &operator=(const SignalDirectoryLock &) = delete;

private:
  int descriptor;
};

void removeStaleSignal(const std::string &path) {
  struct stat status{};
  if (lstat(path.c_str(), &status) < 0) {
    if (errno == ENOENT)
      return;
    throw SocketException("inspect signal socket", errno);
  }
  if (!S_ISSOCK(status.st_mode) || status.st_uid != geteuid())
    throw SocketException("unexpected signal socket path");
  UnixLowLevelSocket probe;
  probe.initialize(LowLevelSocket::AF_UNIX_, LowLevelSocket::SOCK_STREAM_, 0);
  try {
    probe.connect(path, 0, LowLevelSocket::AF_UNIX_);
  } catch (const SocketException &error) {
    if (error.code().value() != ECONNREFUSED)
      throw;
    if (unlink(path.c_str()) < 0)
      throw SocketException("remove stale signal socket", errno);
    return;
  }
  throw SocketException("signal waiter is already active");
}
}

SocketSignal::SocketSignal(std::string name, bool role)
    : Signal(name, role), path(signalPath(name)) {
  if (role == ROLE_WAITER) {
    const SignalDirectoryLock lock(path);
    removeStaleSignal(path);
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
  UnixLowLevelSocket connection;
  connection.initialize(LowLevelSocket::AF_UNIX_, LowLevelSocket::SOCK_STREAM_, 0);
  connection.connect(path, 0, LowLevelSocket::AF_UNIX_);
  if (!connection.peerIsSameUser())
    throw SocketException("unexpected signal receiver");
  connection.send(&signalByte, 1);
}

void SocketSignal::wait() {
  if (!socket)
    throw SocketException("signal sender cannot wait");
  for (;;) {
      auto accepted = socket->accept();
      if (!accepted->peerIsSameUser())
          continue;
      char byte = 0;
      accepted->setReceiveTimeout(100);
      try {
          if (accepted->receive(&byte, 1) == 1 && byte == signalByte)
              return;
      } catch (const SocketException &) {
          // A peer may disconnect without delivering a signal.
      }
  }
}

SocketSignal::~SocketSignal() {
  if (!socket)
    return;
  try {
    const SignalDirectoryLock lock(path);
    struct stat current{};
    if (lstat(path.c_str(), &current) == 0 && S_ISSOCK(current.st_mode) &&
        current.st_dev == device && current.st_ino == inode)
      unlink(path.c_str());
  } catch (const SocketException &) {
    // A later waiter can recover the pathname once its directory is available.
  }
}
