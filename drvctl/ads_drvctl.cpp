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

class ControllerLock {
public:
  ControllerLock() : fd(open(ADS_DRVCTL_LOCK_PATH, O_CREAT | O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600)) {}
  ~ControllerLock() { if (fd >= 0) close(fd); }
  ControllerLock(const ControllerLock &) = delete;
  ControllerLock &operator=(const ControllerLock &) = delete;
  bool acquire() const {
    struct stat entry{};
    return fd >= 0 && fstat(fd, &entry) == 0 && S_ISREG(entry.st_mode) &&
           entry.st_uid == geteuid() && flock(fd, LOCK_EX | LOCK_NB) == 0;
  }

private:
  int fd;
};

bool configure(const ModuleSettings &settings, std::vector<const char *> &created) {
  const int setupMajor = deviceMajor("ads_sniffer");
  if (setupMajor <= 0) {
    std::cerr << "ads_sniffer not found in " << ADS_PROC_DEVICES_PATH << '\n';
    return false;
  }
  if (!createDevice(setupDevice, setupMajor, created))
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
      ok = runTool(settings.policyLoader.c_str(), {"--load-policy", settings.policyDatabase});
      if (!ok)
        std::cerr << "Could not load the saved firewall policy.\n";
    }
    if (ok)
      ok = send(settings.drop ? "drop_packets" : "pass_packets");
    if (ok)
      ok = send(settings.capture ? "sniffer" : "filter");
    if (ok && settings.capture) {
      const int majorNumber = deviceMajor("ads_sniff_mmap");
      if (majorNumber <= 0)
        std::cerr << "ads_sniff_mmap not found in " << ADS_PROC_DEVICES_PATH << '\n';
      ok = majorNumber > 0 && createDevice(captureDevice, majorNumber, created);
    }
  }
  if (close(fd) < 0) {
    perror(setupDevice);
    return false;
  }
  return ok;
}

bool start(const ModuleSettings &settings) {
  if (!runTool("modprobe", {"nf_defrag_ipv4"})) {
    std::cerr << "Unable to load IPv4 defragmentation support.\n";
    return false;
  }
  if (!runTool("insmod", {settings.directory + "/ads_netfilter.ko"})) {
    std::cout << "Unable to install module!\n";
    return false;
  }
  std::vector<const char *> created;
  if (configure(settings, created))
    return true;
  if (runTool("rmmod", {"ads_netfilter"})) {
    for (const char *path : created)
      removeDevice(path);
  } else {
    std::cerr << "Unable to unload module after setup failure.\n";
  }
  return false;
}

bool stop() {
  const int setupMajor = deviceMajor("ads_sniffer");
  const int captureMajor = deviceMajor("ads_sniff_mmap");
  if (!runTool("rmmod", {"ads_netfilter"})) {
    std::cout << "Unable to unload module!\n";
    return false;
  }
  const bool setupRemoved = removeRegisteredDevice(setupDevice, setupMajor);
  const bool captureRemoved = removeRegisteredDevice(captureDevice, captureMajor);
  return setupRemoved && captureRemoved;
}

bool validateRestart(const ModuleSettings &settings) {
  const auto module = settings.directory + "/ads_netfilter.ko";
  if (access(module.c_str(), R_OK) < 0) {
    perror(module.c_str());
    return false;
  }
  if ((settings.capture || settings.drop) && !if_nametoindex(settings.interfaceName.c_str())) {
    perror(settings.interfaceName.c_str());
    return false;
  }
  if (settings.drop && !runTool(settings.policyLoader.c_str(), {"--check-policy", settings.policyDatabase})) {
    std::cerr << "Could not validate the saved firewall policy before restart\n";
    return false;
  }
  return true;
}

bool restart(const ModuleSettings &settings) {
  return validateRestart(settings) && stop() && start(settings);
}
}

int main(int argc, char **argv) {
  const std::string_view action = argc == 2 ? argv[1] : "";
  if (action != "start" && action != "stop" && action != "restart") {
    std::cout << "ads .ko configurator. Usage ads_drvctl start|stop|restart\n";
    return 2;
  }
  const ControllerLock lock;
  if (!lock.acquire()) {
    std::cerr << "Another module operation is in progress or the controller lock is unavailable\n";
    return 1;
  }
  if (action == "stop")
    return stop() ? 0 : 1;

  const auto settings = drvctl::loadSettings("module.conf");
  if (!settings)
    return 1;
  const bool applied = action == "restart" ? restart(*settings) : start(*settings);
  return applied ? 0 : 1;
}
