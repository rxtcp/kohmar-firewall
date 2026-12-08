/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef NETLINK_MANAGER_H
#define NETLINK_MANAGER_H

#include "../../domain/saved_policy.h"
#include "../../../KernelAbi/ads_abi.h"

#include <QByteArray>
#include <QList>
#include <chrono>
#include <linux/netlink.h>
#include <mutex>
#ifndef Q_MOC_RUN
#include <span>
#endif
#include <sys/socket.h>

namespace policy {
struct AutomaticRule;
}

class NetLinkManager {
public:
  using PolicyResult = policy::PublicationResult;
  NetLinkManager();
  ~NetLinkManager();
  NetLinkManager(const NetLinkManager &) = delete;
  NetLinkManager &operator=(const NetLinkManager &) = delete;

  bool sendCommand(const Command &command);
  PolicyResult setFiltering(bool enabled);
  PolicyResult addAutomaticRule(const policy::AutomaticRule &rule);
  PolicyResult removeAutomaticRule(const policy::AutomaticRule &rule);
  bool clearAutomaticRules();
  PolicyResult publishSavedPolicy(const policy::SavedPolicy &snapshot);
  policy::PublicationReport publishSavedPolicyWithStatus(const policy::SavedPolicy &snapshot);
  policy::PolicyObservation inspectSavedPolicy();
  std::optional<policy::AppliedPolicy> readAppliedPolicy();
  std::optional<policy::AppliedPolicy> readAutomaticPolicy();
  std::optional<policy::FilterState> readFilterState();
  bool getFirewallState(AdsFirewallState &state);

private:
  int socketFd = -1;
  int kernelError = 0;
  int transportError = 0;
  __u32 localPort = 0;
  unsigned int sequence = 0;
  __u16 familyId = 0;
  std::mutex exchangeMutex;
  std::chrono::steady_clock::time_point exchangeDeadline = std::chrono::steady_clock::time_point::max();

  std::optional<policy::AppliedPolicy> readAppliedRules(int action);
  bool readRules(int action, QList<AdsListedRule> &rules);
  bool readFirewallState(AdsFirewallState &state);
  bool openSocket();
  bool findFamily();
  bool sendAttribute(__u16 family, __u8 command, __u8 version, __u16 attribute,
                     std::span<const std::byte> payload, const QByteArray *rules = nullptr);
  QByteArray receiveAttribute(__u16 family, __u8 command, __u8 version, __u16 attribute);
  bool sendRequest(const Command &command, const QByteArray *rules = nullptr);
  QByteArray receiveReply();
  PolicyResult sendFilteringCommand(const Command &command);
  PolicyResult sendRuleCommand(const Command &command);
  PolicyResult changeAutomaticRule(int action, const policy::AutomaticRule &rule);
};

#endif
