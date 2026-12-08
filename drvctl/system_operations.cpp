/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Staroletov, Chudov
 */

#include "system_operations.h"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <spawn.h>
#include <sstream>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

#ifndef ADS_PROC_DEVICES_PATH
#define ADS_PROC_DEVICES_PATH "/proc/devices"
#endif

#ifndef ADS_DRVCTL_TIMEOUT_MS
#define ADS_DRVCTL_TIMEOUT_MS 30000
#endif

extern char **environ;

namespace drvctl {

bool trustedFile(const std::string &path, FileRequirement requirement) {
  const std::filesystem::path file(path);
  const auto reject = [](const std::filesystem::path &entry, const char *reason) {
    std::cerr << "Untrusted path " << entry << ": " << reason << '\n';
    return false;
  };
  if (!file.is_absolute() || !file.has_filename() || path.find('\0') != std::string::npos)
    return reject(path, "expected an absolute file path");

  // Every parent is protected against replacement by an unprivileged user.
  auto current = file.root_path();
  for (const auto &component : file.relative_path()) {
    if (component == "." || component == "..")
      return reject(path, "relative components are forbidden");
    current /= component;
    const bool leaf = current == file;
    struct stat entry {};
    if (lstat(current.c_str(), &entry) < 0) {
      if (requirement == FileRequirement::Optional && leaf && errno == ENOENT)
        return true;
      return reject(current, std::strerror(errno));
    }
    if (entry.st_uid != 0 || (entry.st_mode & (S_IWGRP | S_IWOTH)) != 0)
      return reject(current, "must be owned by root and writable only by root");
    if (leaf ? !S_ISREG(entry.st_mode) : !S_ISDIR(entry.st_mode))
      return reject(current, leaf ? "expected a regular file" : "expected a directory");
    if (leaf && requirement == FileRequirement::Executable && (entry.st_mode & S_IXUSR) == 0)
      return reject(current, "file is not executable by its owner");
  }
  return true;
}

namespace {

using Clock = std::chrono::steady_clock;

pid_t waitFor(pid_t child, int &status, Clock::time_point deadline) {
  do {
    const pid_t result = waitpid(child, &status, WNOHANG);
    if (result > 0 || (result < 0 && errno != EINTR))
      return result;
    std::this_thread::sleep_until(std::min(deadline, Clock::now() + std::chrono::milliseconds(10)));
  } while (Clock::now() < deadline);
  return 0;
}

} // namespace

bool runTool(LaunchMode mode, const char *stage, const std::string &tool,
             const std::vector<std::string> &arguments, const char *commandName) {
  const auto report = [&](const std::string &detail) {
    std::cerr << stage << " (" << tool << "): " << detail << '\n';
    return false;
  };
  std::vector<char *> args{const_cast<char *>(commandName ? commandName : tool.c_str())};
  for (const auto &argument : arguments)
    args.push_back(const_cast<char *>(argument.c_str()));
  args.push_back(nullptr);

  posix_spawnattr_t attributes;
  int error = posix_spawnattr_init(&attributes);
  if (error)
    return report(std::strerror(error));
  const auto destroyAttributes = [](posix_spawnattr_t *value) { posix_spawnattr_destroy(value); };
  const std::unique_ptr<posix_spawnattr_t, decltype(destroyAttributes)> cleanupAttributes(&attributes,
                                                                                          destroyAttributes);
  error = posix_spawnattr_setflags(&attributes, POSIX_SPAWN_SETPGROUP);
  if (!error)
    error = posix_spawnattr_setpgroup(&attributes, 0);
  if (error)
    return report(std::strerror(error));

  posix_spawn_file_actions_t actions;
  error = posix_spawn_file_actions_init(&actions);
  if (error)
    return report(std::strerror(error));
  const auto destroyActions = [](posix_spawn_file_actions_t *value) {
    posix_spawn_file_actions_destroy(value);
  };
  const std::unique_ptr<posix_spawn_file_actions_t, decltype(destroyActions)> cleanupActions(&actions,
                                                                                             destroyActions);
  char path[] = "PATH=/usr/sbin:/usr/bin";
  char locale[] = "LC_ALL=C.UTF-8";
  char *cleanEnvironment[]{path, locale, nullptr};

  pid_t child{};
  if (mode == LaunchMode::Installed) {
    error = posix_spawn_file_actions_addchdir_np(&actions, "/");
    if (!error)
      error = posix_spawn(&child, tool.c_str(), &actions, &attributes, args.data(), cleanEnvironment);
  } else {
    error = posix_spawnp(&child, tool.c_str(), &actions, &attributes, args.data(), environ);
  }
  if (error)
    return report(std::strerror(error));

  int status{};
  const auto timeout = std::chrono::milliseconds(ADS_DRVCTL_TIMEOUT_MS);
  const pid_t result = waitFor(child, status, Clock::now() + timeout);
  if (result == 0) {
    report("timed out after " + std::to_string(timeout.count()) + " ms");
    if (kill(-child, SIGKILL) < 0 && errno != ESRCH)
      report("cannot terminate process group: " + std::string(std::strerror(errno)));
    if (waitFor(child, status, Clock::now() + std::chrono::seconds(1)) != child)
      report("cannot confirm child has exited");
    return false;
  }
  if (result < 0)
    return report("waitpid failed: " + std::string(std::strerror(errno)));
  if (WIFSIGNALED(status))
    return report("terminated by signal " + std::to_string(WTERMSIG(status)));
  if (WIFEXITED(status) && WEXITSTATUS(status) != 0)
    return report("exited with status " + std::to_string(WEXITSTATUS(status)));
  return WIFEXITED(status);
}

bool createDevice(const char *path, unsigned majorNumber, std::vector<const char *> &configured) {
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

std::optional<unsigned> deviceMajor(const char *deviceName) {
  std::ifstream devices(ADS_PROC_DEVICES_PATH);
  std::string line, name;
  int number;
  while (std::getline(devices, line)) {
    if (line == "Block devices:")
      break;
    std::istringstream entry(line);
    if (entry >> number >> name && name == deviceName && number > 0)
      return static_cast<unsigned>(number);
  }
  return std::nullopt;
}

bool removeRegisteredDevice(const char *path, std::optional<unsigned> majorNumber) {
  struct stat entry{};
  if (!majorNumber)
    return true;
  if (lstat(path, &entry) < 0)
    return errno == ENOENT;
  if (!S_ISCHR(entry.st_mode) || entry.st_rdev != makedev(*majorNumber, 0))
    return true;
  return removeDevice(path);
}

} // namespace drvctl
