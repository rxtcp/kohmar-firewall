/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Staroletov, Chudov
 */

#include "../Common/utils/ConfigReader.h"
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <spawn.h>
#include <sstream>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

#ifndef ADS_PROC_DEVICES_PATH
#define ADS_PROC_DEVICES_PATH "/proc/devices"
#endif

extern char **environ;

namespace {
const char setupDevice[] = "/dev/ads_drv_setup";
const char captureDevice[] = "/dev/ads_sniff_mmap";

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

bool createDevice(const char *path, int majorNumber, std::vector<const char *> &created) {
  const auto device = makedev(majorNumber, 0);
  if (mknod(path, S_IFCHR | 0600, device) == 0) {
    created.push_back(path);
  } else {
    struct stat existing{};
    if (errno != EEXIST || lstat(path, &existing) < 0 ||
        !S_ISCHR(existing.st_mode) || existing.st_rdev != device) {
      perror(path);
      return false;
    }
  }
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
  if (!isBoolean(capture) || !isBoolean(drop) || !isBoolean(logging) ||
      settings.ringSize <= 0 || settings.minimumSize < 0 ||
      settings.directory.empty() || settings.interfaceName.empty()) {
    std::cerr << "Invalid configuration in module.conf\n";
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
  bool ok = true;
  if (settings.capture || settings.drop) {
    ok = send("pr " + settings.priority) &&
         send("tt " + settings.target) && send("if " + settings.interfaceName) &&
         send(settings.drop ? "drop_packets" : "pass_packets");
    if (ok && settings.capture) {
      ok = send("bf " + std::to_string(settings.ringSize)) &&
           send("ms " + std::to_string(settings.minimumSize));
    }
    if (ok && settings.drop) {
      std::vector<std::string> args{"--load-policy"};
      if (!settings.policyDatabase.empty())
        args.push_back(settings.policyDatabase);
      ok = runTool(settings.policyLoader.c_str(), args);
      if (!ok)
        std::cerr << "Could not load the saved firewall policy.\n";
    }
    if (ok)
      ok = send(settings.capture ? "sniffer" : "filter");
    if (ok && settings.capture) {
      const int majorNumber = deviceMajor("ads_sniff_mmap");
      if (majorNumber <= 0)
        std::cerr << "ads_sniff_mmap not found in " << ADS_PROC_DEVICES_PATH << '\n';
      ok = majorNumber > 0 && createDevice(captureDevice, majorNumber, created);
    }
  }
  if (ok)
    ok = send(settings.logging ? "logging" : "nologging");
  if (close(fd) < 0) {
    perror(setupDevice);
    return false;
  }
  return ok;
}

bool start() {
  ModuleSettings settings{};
  if (!loadSettings(settings))
    return false;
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
}

int main(int argc, char **argv) {
  if (argc == 2) {
    const std::string action(argv[1]);
    if (action == "start") return start() ? 0 : 1;
    if (action == "stop") return stop() ? 0 : 1;
    if (action == "restart") return stop() && start() ? 0 : 1;
  }
  std::cout << "ads .ko configurator. Usage ads_drvctl start|stop|restart\n";
  return 2;
}
