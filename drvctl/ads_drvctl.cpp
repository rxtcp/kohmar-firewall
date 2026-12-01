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

bool runModuleTool(const char *tool, const std::string &argument) {
  char *args[] = {const_cast<char *>(tool), const_cast<char *>(argument.c_str()), nullptr};
  pid_t child;
  int error = posix_spawnp(&child, tool, nullptr, nullptr, args, environ);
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

int captureMajor() {
  std::ifstream devices(ADS_PROC_DEVICES_PATH);
  std::string line, name;
  int number;
  while (std::getline(devices, line)) {
    std::istringstream entry(line);
    if (entry >> number >> name && name == "ads_sniff_mmap" && number > 0)
      return number;
  }
  std::cout << "ads_sniff_mmap not found in " << ADS_PROC_DEVICES_PATH << '\n';
  return -1;
}

bool configure(ConfigReader &config, std::vector<const char *> &created) {
  if (!createDevice(setupDevice, 232, created))
    return false;
  int fd = open(setupDevice, O_WRONLY | O_NOFOLLOW);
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
  if (config.getGlobalProperty("sniffer", "on") == "on") {
    const auto target = config.getGlobalProperty("target", config.getGlobalProperty("targert", "local_both"));
    ok = send("pr " + config.getGlobalProperty("priority", "first")) &&
         send("tt " + target) && send("if " + config.getGlobalProperty("iface", "eth0")) &&
         send(config.getGlobalProperty("drop_packets", "off") == "on" ? "drop_packets" : "pass_packets") &&
         send("bf " + std::to_string(config.getGlobalProperty("sniffer_memory_map_size", 41943040))) &&
         send("mf 0") && send("mg 0") &&
         send("ms " + std::to_string(config.getGlobalProperty("min_packet_size", 0))) &&
         send("sniffer");
    if (ok) {
      int number = captureMajor();
      ok = number > 0 && createDevice(captureDevice, number, created);
    }
  }
  if (ok)
    ok = send(config.getGlobalProperty("logging", "on") == "on" ? "logging" : "nologging");
  if (close(fd) < 0) {
    perror(setupDevice);
    return false;
  }
  return ok;
}

bool start() {
  ConfigReader config("module.conf");
  if (!runModuleTool("modprobe", "nf_defrag_ipv4")) {
    std::cerr << "Unable to load IPv4 defragmentation support.\n";
    return false;
  }
  if (!runModuleTool("insmod", config.getGlobalProperty("path_to_ads_drv", ".") + "/ads_netfilter.ko")) {
    std::cout << "Unable to install module!\n";
    return false;
  }
  std::vector<const char *> created;
  if (configure(config, created))
    return true;
  if (runModuleTool("rmmod", "ads_netfilter")) {
    for (const char *path : created)
      removeDevice(path);
  } else {
    std::cerr << "Unable to unload module after setup failure.\n";
  }
  return false;
}

bool stop() {
  if (!runModuleTool("rmmod", "ads_netfilter")) {
    std::cout << "Unable to unload module!\n";
    return false;
  }
  bool ok = removeDevice(setupDevice);
  return removeDevice(captureDevice) && ok;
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
  return 0;
}
