/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef NETLINK_MANAGER_H
#define NETLINK_MANAGER_H

#include "../Policy/domain/saved_policy.h"
#include "structs.h"

#include <QList>
#include <linux/netlink.h>
#include <mutex>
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
  bool sendRuleToKernel(const Rule *rule);
  PolicyResult addAutomaticRule(const policy::AutomaticRule &rule);
  bool deleteRuleFromKernel(const Rule *rule);
  bool deleteMatchingRuleFromKernel(const Rule &rule);
  PolicyResult removeAutomaticRule(const policy::AutomaticRule &rule);
  bool clearAutomaticRules();
  bool updateRuleInKernel(const Rule *rule);
  bool getSavedRulesFromKernel(QList<Rule *> *rules);
  bool getDynamicRulesFromKernel(QList<Rule *> *rules);
  PolicyResult replaceSavedRules(const QList<Rule> &rules);
  PolicyResult publishSavedPolicy(const policy::SavedPolicy &snapshot);
  std::optional<policy::AppliedPolicy> readAppliedPolicy();
  std::optional<policy::AppliedPolicy> readAutomaticPolicy();
  std::optional<policy::FilterState> readFilterState();
  bool getFirewallState(AdsFirewallState &state);

private:
  int socketFd = -1;
  int kernelError = 0;
  __u32 localPort = 0;
  unsigned int sequence = 0;
  __u16 familyId = 0;
  std::mutex exchangeMutex;

  bool getRules(int action, QList<Rule *> *rules);
  std::optional<policy::AppliedPolicy> readAppliedRules(int action);
  bool readRules(int action, QList<AdsListedRule> &rules);
  bool readFirewallState(AdsFirewallState &state);
  bool openSocket();
  bool findFamily();
  bool sendAttribute(__u16 family, __u8 command, __u8 version, __u16 attribute,
                     const void *payload, size_t size, const QByteArray *rules = nullptr);
  QByteArray receiveAttribute(__u16 family, __u8 command, __u8 version, __u16 attribute);
  bool sendRequest(const Command &command, const QByteArray *rules = nullptr);
  QByteArray receiveReply();
  PolicyResult sendFilteringCommand(const Command &command);
  PolicyResult sendRuleCommand(int action, const Rule &rule);
  PolicyResult sendRuleCommand(const Command &command);
  PolicyResult changeAutomaticRule(int action, const policy::AutomaticRule &rule);
};

#endif
