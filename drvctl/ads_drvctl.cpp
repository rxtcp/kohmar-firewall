/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Staroletov, Chudov
 */

#include "module_settings.h"
#include "system_operations.h"
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <iostream>
#include <net/if.h>
#include <string_view>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#ifndef ADS_DRVCTL_LOCK_PATH
#define ADS_DRVCTL_LOCK_PATH "/run/kohmar-firewall.lock"
#endif

#ifndef ADS_PROC_DEVICES_PATH
#define ADS_PROC_DEVICES_PATH "/proc/devices"
#endif

namespace {
using namespace drvctl;

const char setupDevice[] = "/dev/ads_drv_setup";
const char captureDevice[] = "/dev/ads_sniff_mmap";
const char kmod[] = "/usr/bin/kmod";

class ControllerLock {
public:
  ControllerLock() : fd(open(ADS_DRVCTL_LOCK_PATH, O_CREAT | O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600)) {}
  ~ControllerLock() { if (fd >= 0) close(fd); }
  ControllerLock(const ControllerLock &) = delete;
  ControllerLock &operator=(const ControllerLock &) = delete;
  bool acquire() const {
    struct stat entry{};
    return fd >= 0 && fstat(fd, &entry) == 0 && S_ISREG(entry.st_mode) && entry.st_uid == geteuid() &&
           (entry.st_mode & (S_IWGRP | S_IWOTH)) == 0 && flock(fd, LOCK_EX | LOCK_NB) == 0;
  }

private:
  int fd;
};

bool runModuleTool(LaunchMode mode, const char *stage, const char *tool, const std::string &argument) {
  if (mode == LaunchMode::Laboratory)
    return runTool(mode, stage, tool, {argument});
  // kmod selects its compatibility command by argv[0].
  return runTool(mode, stage, kmod, {argument}, tool);
}

bool configure(LaunchMode mode, const ModuleSettings &settings, std::vector<const char *> &created) {
  const auto setupMajor = deviceMajor("ads_sniffer");
  if (!setupMajor) {
    std::cerr << "ads_sniffer not found in " << ADS_PROC_DEVICES_PATH << '\n';
    return false;
  }
  if (!createDevice(setupDevice, *setupMajor, created))
    return false;
  int fd = open(setupDevice, O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) {
    std::cout << "Can't access character data device " << setupDevice << '\n';
    perror(setupDevice);
    return false;
  }

  auto send = [fd](std::string command) {
    command += '\n';
    ssize_t written;
    do {
      written = write(fd, command.data(), command.size());
    } while (written < 0 && errno == EINTR);
    if (written == static_cast<ssize_t>(command.size()))
      return true;
    std::cerr << "Configuration failed for " << command
              << (written < 0 ? std::strerror(errno) : "short write") << '\n';
    return false;
  };
  bool ok = send(settings.logging ? "logging" : "nologging");
  if (ok && (settings.capture || settings.drop)) {
    ok = send("pr " + settings.priority) &&
         send("tt " + settings.target) && send("if " + settings.interfaceName);
    if (ok && settings.capture) {
      ok = send("bf " + std::to_string(settings.ringSize)) &&
           send("ms " + std::to_string(settings.minimumSize));
    }
    if (ok && settings.drop) {
      ok = runTool(mode, "Load saved policy", settings.policyLoader,
                   {"--load-policy", settings.policyDatabase});
      if (!ok)
        std::cerr << "Could not load the saved firewall policy.\n";
    }
    if (ok)
      ok = send(settings.drop ? "drop_packets" : "pass_packets");
    if (ok)
      ok = send(settings.capture ? "sniffer" : "filter");
    if (ok && settings.capture) {
      const auto majorNumber = deviceMajor("ads_sniff_mmap");
      if (!majorNumber)
        std::cerr << "ads_sniff_mmap not found in " << ADS_PROC_DEVICES_PATH << '\n';
      ok = majorNumber && createDevice(captureDevice, *majorNumber, created);
    }
  }
  if (close(fd) < 0) {
    perror(setupDevice);
    return false;
  }
  return ok;
}

bool start(LaunchMode mode, const ModuleSettings &settings) {
  if (!runModuleTool(mode, "Load IPv4 defragmentation", "modprobe", "nf_defrag_ipv4")) {
    std::cerr << "Unable to load IPv4 defragmentation support.\n";
    return false;
  }
  if (!runModuleTool(mode, "Insert firewall module", "insmod", settings.directory + "/ads_netfilter.ko")) {
    std::cout << "Unable to install module!\n";
    return false;
  }
  std::vector<const char *> created;
  if (configure(mode, settings, created))
    return true;
  if (runModuleTool(mode, "Roll back firewall module", "rmmod", "ads_netfilter")) {
    for (const char *path : created)
      removeDevice(path);
  } else {
    std::cerr << "Unable to unload module after setup failure.\n";
  }
  return false;
}

bool stop(LaunchMode mode) {
  const auto setupMajor = deviceMajor("ads_sniffer");
  const auto captureMajor = deviceMajor("ads_sniff_mmap");
  if (!runModuleTool(mode, "Unload firewall module", "rmmod", "ads_netfilter")) {
    std::cout << "Unable to unload module!\n";
    return false;
  }
  const bool setupRemoved = removeRegisteredDevice(setupDevice, setupMajor);
  const bool captureRemoved = removeRegisteredDevice(captureDevice, captureMajor);
  return setupRemoved && captureRemoved;
}

bool validateRestart(LaunchMode mode, const ModuleSettings &settings) {
  const auto module = settings.directory + "/ads_netfilter.ko";
  if (access(module.c_str(), R_OK) < 0) {
    perror(module.c_str());
    return false;
  }
  if ((settings.capture || settings.drop) && !if_nametoindex(settings.interfaceName.c_str())) {
    perror(settings.interfaceName.c_str());
    return false;
  }
  if (settings.drop && !runTool(mode, "Check saved policy before restart", settings.policyLoader,
                                {"--check-policy", settings.policyDatabase})) {
    std::cerr << "Could not validate the saved firewall policy before restart\n";
    return false;
  }
  return true;
}

bool restart(LaunchMode mode, const ModuleSettings &settings) {
  return validateRestart(mode, settings) && stop(mode) && start(mode, settings);
}

bool validateInstalledFiles(const ModuleSettings &settings) {
  if (!trustedFile(settings.directory + "/ads_netfilter.ko"))
    return false;
  if (!settings.drop)
    return true;
  if (!trustedFile(settings.policyLoader, FileRequirement::Executable) ||
      !trustedFile(settings.policyDatabase))
    return false;
  for (const char *suffix : {"-wal", "-shm", "-journal", ".policy.lock"}) {
    if (!trustedFile(settings.policyDatabase + suffix, FileRequirement::Optional))
      return false;
  }
  return true;
}
}

int main(int argc, char **argv) {
  const std::string_view action = argc >= 2 ? argv[1] : "";
  const bool lab = argc == 3 && std::string_view(argv[2]) == "--lab";
  const bool configSelected = argc == 4 && std::string_view(argv[2]) == "--config";
  const bool validAction = action == "stop" ? (argc == 2 || lab)
                                            : (action == "start" || action == "restart" ||
                                               action == "start-monitor" || action == "policy-database") &&
                                                  (lab || configSelected);
  if (!validAction) {
    std::cout << "Usage ads_drvctl start|stop|restart|start-monitor|policy-database [--config "
                 "/absolute/module.conf | --lab]\n";
    return 2;
  }
  const auto mode = lab ? LaunchMode::Laboratory : LaunchMode::Installed;
  const std::string config = lab ? "module.conf" : configSelected ? argv[3] : "";
  if (action == "policy-database") {
    if (!lab && !trustedFile(config))
      return 1;
    const auto settings = drvctl::loadSettings(config);
    if (!settings)
      return 1;
    if (!settings->policyDatabase.empty())
      std::cout << settings->policyDatabase << '\n';
    return 0;
  }
  if (!lab && !trustedFile(kmod, FileRequirement::Executable))
    return 1;
  const ControllerLock lock;
  if (!lock.acquire()) {
    std::cerr << "Another module operation is in progress or the controller lock is unavailable\n";
    return 1;
  }
  if (action == "stop")
    return stop(mode) ? 0 : 1;

  if (!lab && !trustedFile(config))
    return 1;
  auto settings = drvctl::loadSettings(config);
  if (!settings || (!lab && !validateInstalledFiles(*settings)))
    return 1;
  if (action == "start-monitor") {
    if (!settings->capture) {
      std::cerr << "Monitoring requires sniffer=on\n";
      return 1;
    }
    settings->drop = false;
  }
  const bool applied = action == "restart" ? restart(mode, *settings) : start(mode, *settings);
  return applied ? 0 : 1;
}
