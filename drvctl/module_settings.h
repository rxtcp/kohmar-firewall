/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Staroletov, Chudov
 */

#ifndef ADS_DRVCTL_MODULE_SETTINGS_H
#define ADS_DRVCTL_MODULE_SETTINGS_H

#include <optional>
#include <string>

namespace drvctl {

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

std::optional<ModuleSettings> loadSettings(const std::string &path);

} // namespace drvctl

#endif
