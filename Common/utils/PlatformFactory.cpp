#include "PlatformFactory.h"

using namespace std;

// platform specific UNIX includes
#if defined(__GNUC__) && defined(__unix__)
#include "DaemonService.h"
#include "PosixThread.h"
#include "UnixLowLevelSocket.h"
#include "UnixSemaphore.h"

#include <charconv>
#include <cerrno>
#include <fstream>
#include <optional>
#include <sstream>
#include <string_view>
#include <sys/file.h>
#include <sys/syscall.h>
#include <utility>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <syslog.h>
#include <unistd.h>

// windows includes - not implemented
#elif defined(WIN32)
// include something else
#endif

PlatformFactory::PlatformFactory() {}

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

/* how can we calculate a file for pid storing? */
std::string
PlatformFactory::calculateFilenameToStorePID(std::string processName) {
  return "/var/run/" + processName + ".pid";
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

namespace {
struct Descriptor {
  int fd;
  ~Descriptor() { if (fd >= 0) close(fd); }
  int release() { return std::exchange(fd, -1); }
};

bool privatePidFile(int fd) {
  struct stat status{};
  return fstat(fd, &status) == 0 && S_ISREG(status.st_mode) && status.st_nlink == 1 &&
         status.st_uid == geteuid() && !(status.st_mode & (S_IWGRP | S_IWOTH));
}

std::string processStartTime(int pid) {
  std::ifstream stat("/proc/" + std::to_string(pid) + "/stat");
  std::string line, field;
  if (!std::getline(stat, line))
    return {};
  const auto nameEnd = line.rfind(')');
  if (nameEnd == std::string::npos)
    return {};
  std::istringstream fields(line.substr(nameEnd + 1));
  for (int index = 3; index <= 22; ++index)
    if (!(fields >> field))
      return {};
  return field;
}

struct PidRecord {
  int pid;
  std::string startTime;
};

std::optional<PidRecord> readPidFile(const std::string &path) {
  const Descriptor file{open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)};
  if (file.fd < 0 || !privatePidFile(file.fd))
    return std::nullopt;
  // The writer holds this lock for its lifetime. Unlocked content may be stale.
  if (flock(file.fd, LOCK_EX | LOCK_NB) == 0 || errno != EWOULDBLOCK)
    return std::nullopt;
  char bytes[128];
  ssize_t size;
  do {
    size = read(file.fd, bytes, sizeof(bytes));
  } while (size < 0 && errno == EINTR);
  if (size <= 0 || size == sizeof(bytes) || bytes[size - 1] != '\n')
    return std::nullopt;
  const std::string_view record(bytes, size - 1);
  const auto split = record.find(' ');
  if (split == std::string_view::npos)
    return std::nullopt;
  int pid = 0;
  const auto limit = record.data() + split;
  const auto parsed = std::from_chars(record.data(), limit, pid);
  const auto start = record.substr(split + 1);
  if (parsed.ec != std::errc{} || parsed.ptr != limit || pid <= 1 || start.empty() ||
      start.find_first_not_of("0123456789") != std::string_view::npos)
    return std::nullopt;
  return PidRecord{pid, std::string(start)};
}
}

bool PlatformFactory::checkRunningAndSavePID(std::string processName) {
  const auto path = calculateFilenameToStorePID(processName);
  Descriptor file{open(path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0644)};
  if (file.fd < 0 || !privatePidFile(file.fd))
    throw ServiceException("Cannot open PID file " + path);
  if (flock(file.fd, LOCK_EX | LOCK_NB) < 0) {
    if (errno == EWOULDBLOCK)
      return true;
    throw ServiceException("Cannot lock PID file " + path);
  }
  const int pid = getpid();
  const auto started = processStartTime(pid);
  const auto record = std::to_string(pid) + ' ' + started + '\n';
  ssize_t written = -1;
  if (!started.empty() && ftruncate(file.fd, 0) == 0) {
    do {
      written = write(file.fd, record.data(), record.size());
    } while (written < 0 && errno == EINTR);
  }
  if (written != static_cast<ssize_t>(record.size()))
    throw ServiceException("Cannot write PID file " + path);
  pidLocks.emplace(std::move(processName), file.fd);
  file.release();
  return false;
}

void PlatformFactory::releasePID(const std::string &processName) {
  const auto entry = pidLocks.find(processName);
  if (entry == pidLocks.end())
    return;
  close(entry->second);
  pidLocks.erase(entry);
}

int PlatformFactory::findPID(std::string processName) {
  const auto record = readPidFile(calculateFilenameToStorePID(processName));
  return record && processStartTime(record->pid) == record->startTime ? record->pid : -1;
}

void PlatformFactory::signalProcess(const std::string &processName, int signal) {
  const auto record = readPidFile(calculateFilenameToStorePID(processName));
  if (!record)
    throw ServiceException(processName + " is not running");
  const Descriptor process{int(syscall(SYS_pidfd_open, record->pid, 0))};
  if (process.fd < 0 || processStartTime(record->pid) != record->startTime)
    throw ServiceException(processName + " is not running");
  if (syscall(SYS_pidfd_send_signal, process.fd, signal, nullptr, 0) < 0)
    throw ServiceException("Cannot signal " + processName + ": " + strerror(errno));
}

PlatformFactory::~PlatformFactory() {
  for (const auto &entry : pidLocks)
    close(entry.second);
}
