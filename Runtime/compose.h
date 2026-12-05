#ifndef RUNTIME_COMPOSE_H
#define RUNTIME_COMPOSE_H

#include "application.h"

class NetLinkManager;
class PacksReceiver;

std::unique_ptr<AdsApplication> createAdsApplication(DetectorScorers scorers = {});
std::unique_ptr<AdsApplication> composeAdsApplication(std::unique_ptr<PacksReceiver> capture,
                                                      std::unique_ptr<NetLinkManager> kernel);
std::unique_ptr<AdsApplication> bindAdsApplication(PacksReceiver &capture, NetLinkManager *kernel);

bool validatePolicyFile(const QString &path, bool refreshNames);
PolicyOperations::BootStatus loadPolicyAtStartup(const QString &path);

#endif
