/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Staroletov, Chudov
 */

#include "../Common/utils/ConfigReader.h"
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <net/if.h>
#include <spawn.h>
#include <string_view>
#include <sys/file.h>
#include <sstream>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

#ifndef ADS_PROC_DEVICES_PATH
#define ADS_PROC_DEVICES_PATH "/proc/devices"
#endif

#ifndef ADS_DRVCTL_LOCK_PATH
#define ADS_DRVCTL_LOCK_PATH "/run/kohmar-firewall.lock"
#endif

extern char **environ;

namespace {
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
    if (errno != EEXIST || lstat(path, &existing) < 0 ||
        !S_ISCHR(existing.st_mode) || existing.st_rdev != device) {
      perror(path);
      return false;
    }
  }
  configured.push_back(path);
  if (chmod(path, 0600) == 0) return true;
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

struct ModuleSettings {
  std::string directory;
  std::string target;
  std::string priority;
  std::string interfaceName;
  std::string policyLoader;
  std::string policyDatabase;
  int ringSize;
  int minimumSize;
  bool capture;
  bool drop;
  bool logging;
};

bool loadSettings(ModuleSettings &settings) {
  ConfigReader config("module.conf", false);
  if (!config.isOk())
    return false;

  std::map<std::string, std::string> properties;
  config.getAllGlobalProperties(properties);
  constexpr std::array<std::string_view, 12> keys{"path_to_ads_drv", "target", "targert", "priority",
      "iface", "policy_loader", "policy_database", "sniffer_memory_map_size", "min_packet_size", "sniffer",
      "drop_packets", "logging"};
  for (const auto &[key, value] : properties) {
    if (std::find(keys.begin(), keys.end(), key) == keys.end()) {
      std::cerr << "Invalid configuration in module.conf: unknown key " << key << '\n';
      return false;
    }
  }
  const auto number = [&](const char *name, int fallback) {
    return properties.count(name) ? config.getGlobalProperty(name, -1) : fallback;
  };
  const auto capture = config.getGlobalProperty("sniffer", "on");
  const auto drop = config.getGlobalProperty("drop_packets", "off");
  const auto logging = config.getGlobalProperty("logging", "on");
  const auto isBoolean = [](const std::string &value) { return value == "on" || value == "off"; };
  settings = {config.getGlobalProperty("path_to_ads_drv", "."),
              config.getGlobalProperty("target", config.getGlobalProperty("targert", "local_both")),
              config.getGlobalProperty("priority", "first"),
              config.getGlobalProperty("iface", "eth0"),
              config.getGlobalProperty("policy_loader", "ADS"),
              config.getGlobalProperty("policy_database", ""),
              number("sniffer_memory_map_size", 41943040),
              number("min_packet_size", 0), capture == "on", drop == "on", logging == "on"};
  constexpr std::array<std::string_view, 6> targets{"local_both", "pre_routing", "local_in", "forward",
                                                    "local_out", "post_routing"};
  constexpr std::array<std::string_view, 13> priorities{"first", "conntrack_defrag", "raw", "selinux_first",
      "conntrack", "mangle", "nat_dst", "filter", "security", "nat_src", "selinux_last", "conntrack_confirm", "last"};
  if (!isBoolean(capture) || !isBoolean(drop) || !isBoolean(logging) ||
      settings.ringSize < 4096 || settings.ringSize > 64 * 1024 * 1024 || settings.minimumSize < 0 ||
      std::find(targets.begin(), targets.end(), settings.target) == targets.end() ||
      std::find(priorities.begin(), priorities.end(), settings.priority) == priorities.end() ||
      settings.directory.empty() || settings.interfaceName.empty()) {
    std::cerr << "Invalid configuration in module.conf\n";
    return false;
  }
  if (settings.drop && (settings.policyDatabase.empty() || settings.policyLoader.empty())) {
    std::cerr << "Filtering requires policy_database and a policy_loader in module.conf\n";
    return false;
  }
  return true;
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

  ModuleSettings settings{};
  if (!loadSettings(settings))
    return 1;
  const bool applied = action == "restart" ? restart(settings) : start(settings);
  return applied ? 0 : 1;
}
