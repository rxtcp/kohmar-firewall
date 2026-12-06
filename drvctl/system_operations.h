/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Staroletov, Chudov
 */

#ifndef ADS_DRVCTL_SYSTEM_OPERATIONS_H
#define ADS_DRVCTL_SYSTEM_OPERATIONS_H

#include <string>
#include <vector>

namespace drvctl {

bool runTool(const char *tool, const std::vector<std::string> &arguments);
bool createDevice(const char *path, int majorNumber, std::vector<const char *> &configured);
bool removeDevice(const char *path);
bool removeRegisteredDevice(const char *path, int majorNumber);
int deviceMajor(const char *deviceName);

} // namespace drvctl

#endif
