#ifndef RUNTIME_COMPOSE_H
#define RUNTIME_COMPOSE_H

#include "application.h"
#include "../Detection/application/detector_registry.h"

std::unique_ptr<AdsApplication> createAdsApplication(DetectorScorers scorers = {});

bool validatePolicyFile(const QString &path, bool refreshNames);
PolicyOperations::BootStatus loadPolicyAtStartup(const QString &path);

#endif
