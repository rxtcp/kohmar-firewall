/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Staroletov, Chudov
 */

#include "module_settings.h"
#include "../Platform/config/ConfigReader.h"

#include <algorithm>
#include <array>
#include <iostream>
#include <string_view>

namespace drvctl {

std::optional<ModuleSettings> loadSettings(const std::string &path) {
  ConfigReader config(path, false);
  if (!config.isOk())
    return std::nullopt;

  std::map<std::string, std::string> properties;
  config.getAllGlobalProperties(properties);
  constexpr std::array<std::string_view, 11> keys{"path_to_ads_drv",
                                                  "target",
                                                  "priority",
                                                  "iface",
                                                  "policy_loader",
                                                  "policy_database",
                                                  "sniffer_memory_map_size",
                                                  "min_packet_size",
                                                  "sniffer",
                                                  "drop_packets",
                                                  "logging"};
  for (const auto &[key, value] : properties) {
    if (!std::ranges::contains(keys, key)) {
      std::cerr << "Invalid configuration in " << path << ": unknown key " << key << '\n';
      return std::nullopt;
    }
  }
  const auto number = [&](const char *name, int fallback) {
    return properties.count(name) ? config.getGlobalProperty(name, -1) : fallback;
  };
  const auto capture = config.getGlobalProperty("sniffer", "on");
  const auto drop = config.getGlobalProperty("drop_packets", "off");
  const auto logging = config.getGlobalProperty("logging", "on");
  const auto isBoolean = [](const std::string &value) { return value == "on" || value == "off"; };
  ModuleSettings settings{config.getGlobalProperty("path_to_ads_drv", "."),
                          config.getGlobalProperty("target", "local_both"),
                          config.getGlobalProperty("priority", "first"),
                          config.getGlobalProperty("iface", "eth0"),
                          config.getGlobalProperty("policy_loader", "ADS"),
                          config.getGlobalProperty("policy_database", ""),
                          number("sniffer_memory_map_size", 41943040),
                          number("min_packet_size", 0),
                          capture == "on",
                          drop == "on",
                          logging == "on"};
  constexpr std::array<std::string_view, 6> targets{"local_both", "pre_routing", "local_in",
                                                    "forward",    "local_out",   "post_routing"};
  constexpr std::array<std::string_view, 13> priorities{
      "first",  "conntrack_defrag", "raw",     "selinux_first", "conntrack",         "mangle", "nat_dst",
      "filter", "security",         "nat_src", "selinux_last",  "conntrack_confirm", "last"};
  if (!isBoolean(capture) || !isBoolean(drop) || !isBoolean(logging) || settings.ringSize < 4096 ||
      settings.ringSize > 64 * 1024 * 1024 || settings.minimumSize < 0 ||
      !std::ranges::contains(targets, settings.target) ||
      !std::ranges::contains(priorities, settings.priority) || settings.directory.empty() ||
      settings.interfaceName.empty()) {
    std::cerr << "Invalid configuration in " << path << '\n';
    return std::nullopt;
  }
  if (settings.drop && (settings.policyDatabase.empty() || settings.policyLoader.empty())) {
    std::cerr << "Filtering requires policy_database and a policy_loader in " << path << '\n';
    return std::nullopt;
  }
  return settings;
}

} // namespace drvctl
