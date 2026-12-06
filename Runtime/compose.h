#ifndef RUNTIME_COMPOSE_H
#define RUNTIME_COMPOSE_H

#include "application.h"
#include "../Detection/application/detector_registry.h"

class AdsPaths;

std::unique_ptr<AdsApplication> createAdsApplication(DetectorScorers scorers = {});
using AdsApplicationFactory = std::function<std::unique_ptr<AdsApplication>()>;
AdsApplicationFactory prepareAdsApplication(QThread &applicationThread, const AdsPaths &paths,
                                            QString policyDatabase);

bool validatePolicyFile(const QString &path, bool refreshNames);
bool initializePolicyFile(const QString &path);
PolicyOperations::BootResult loadPolicyAtStartup(const QString &path);

#endif
