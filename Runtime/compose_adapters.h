#ifndef RUNTIME_COMPOSE_ADAPTERS_H
#define RUNTIME_COMPOSE_ADAPTERS_H

#include "application.h"

class NetLinkManager;
class PacketReceiver;

std::unique_ptr<AdsApplication> composeAdsApplication(std::unique_ptr<PacketReceiver> capture,
                                                      std::unique_ptr<NetLinkManager> kernel);
std::unique_ptr<AdsApplication> bindAdsApplication(PacketReceiver &capture, NetLinkManager *kernel);

#endif
