/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Staroletov, Chudov
 */

#include "system_operations.h"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include <spawn.h>
#include <sstream>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef ADS_PROC_DEVICES_PATH
#define ADS_PROC_DEVICES_PATH "/proc/devices"
#endif

extern char **environ;

namespace drvctl {

bool runTool(const char *tool, const std::vector<std::string> &arguments) {
  std::vector<char *> args{const_cast<char *>(tool)};
  for (const auto &argument : arguments)
    args.push_back(const_cast<char *>(argument.c_str()));
  args.push_back(nullptr);
  pid_t child;
  int error = posix_spawnp(&child, tool, nullptr, nullptr, args.data(), environ);
  if (error) {
    std::cerr << tool << ": " << std::strerror(error) << '\n';
    return false;
  }
  int status;
  pid_t result;
  do {
    result = waitpid(child, &status, 0);
  } while (result == -1 && errno == EINTR);
  return result == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

bool createDevice(const char *path, int majorNumber, std::vector<const char *> &configured) {
  const auto device = makedev(majorNumber, 0);
  if (mknod(path, S_IFCHR | 0600, device) < 0) {
    struct stat existing{};
    if (errno != EEXIST || lstat(path, &existing) < 0 || !S_ISCHR(existing.st_mode) ||
        existing.st_rdev != device) {
      perror(path);
      return false;
    }
  }
  configured.push_back(path);
  if (chmod(path, 0600) == 0)
    return true;
  perror(path);
  return false;
}

bool removeDevice(const char *path) {
  if (unlink(path) == 0 || errno == ENOENT)
    return true;
  perror(path);
  return false;
}

int deviceMajor(const char *deviceName) {
  std::ifstream devices(ADS_PROC_DEVICES_PATH);
  std::string line, name;
  int number;
  while (std::getline(devices, line)) {
    if (line == "Block devices:")
      break;
    std::istringstream entry(line);
    if (entry >> number >> name && name == deviceName && number > 0)
      return number;
  }
  return -1;
}

bool removeRegisteredDevice(const char *path, int majorNumber) {
  struct stat entry{};
  if (majorNumber <= 0)
    return true;
  if (lstat(path, &entry) < 0)
    return errno == ENOENT;
  if (!S_ISCHR(entry.st_mode) || entry.st_rdev != makedev(majorNumber, 0))
    return true;
  return removeDevice(path);
}

} // namespace drvctl
