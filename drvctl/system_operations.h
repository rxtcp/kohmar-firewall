/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Staroletov, Chudov
 */

#ifndef ADS_DRVCTL_SYSTEM_OPERATIONS_H
#define ADS_DRVCTL_SYSTEM_OPERATIONS_H

#include <optional>
#include <string>
#include <vector>

namespace drvctl {

enum class LaunchMode { Installed, Laboratory };
enum class FileRequirement { Regular, Executable, Optional };

bool trustedFile(const std::string &path, FileRequirement requirement = FileRequirement::Regular);
bool runTool(LaunchMode mode, const char *stage, const std::string &tool,
             const std::vector<std::string> &arguments, const char *commandName = nullptr);
bool createDevice(const char *path, unsigned majorNumber, std::vector<const char *> &configured);
bool removeDevice(const char *path);
bool removeRegisteredDevice(const char *path, std::optional<unsigned> majorNumber);
std::optional<unsigned> deviceMajor(const char *deviceName);

} // namespace drvctl

#endif
