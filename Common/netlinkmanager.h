/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef NETLINK_MANAGER_H
#define NETLINK_MANAGER_H

#include "structs.h"

#include <QList>
#include <linux/netlink.h>
#include <mutex>
#include <sys/socket.h>

class NetLinkManager {
public:
  enum class PolicyResult { Applied, Rejected, Pending };
  NetLinkManager();
  ~NetLinkManager();
  NetLinkManager(const NetLinkManager &) = delete;
  NetLinkManager &operator=(const NetLinkManager &) = delete;

  bool sendCommand(const Command &command);
  PolicyResult setFiltering(bool enabled);
  bool sendRuleToKernel(const Rule *rule);
  PolicyResult addAutomaticRule(const Rule &rule);
  bool deleteRuleFromKernel(const Rule *rule);
  bool deleteMatchingRuleFromKernel(const Rule &rule);
  PolicyResult removeAutomaticRule(const Rule &rule);
  bool updateRuleInKernel(const Rule *rule);
  bool getSavedRulesFromKernel(QList<Rule *> *rules);
  bool getDynamicRulesFromKernel(QList<Rule *> *rules);
  PolicyResult replaceSavedRules(QList<Rule> rules);
  bool getFirewallState(AdsFirewallState &state);

private:
  int socketFd = -1;
  int kernelError = 0;
  __u32 localPort = 0;
  unsigned int sequence = 0;
  __u16 familyId = 0;
  std::mutex exchangeMutex;

  bool getRules(int action, QList<Rule *> *rules);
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
};

#endif
