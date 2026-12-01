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
#include <sys/socket.h>

class NetLinkManager {
public:
  explicit NetLinkManager(int group);
  ~NetLinkManager();
  NetLinkManager(const NetLinkManager &) = delete;
  NetLinkManager &operator=(const NetLinkManager &) = delete;

  void closeNetlinkSocket();
  bool sendCommand(const Command &command);
  bool sendRuleToKernel(const Rule *rule);
  bool deleteRuleFromKernel(const Rule *rule);
  bool updateRuleInKernel(const Rule *rule);
  bool getSavedRulesFromKernel(QList<Rule *> *rules);
  bool getDynamicRulesFromKernel(QList<Rule *> *rules);

private:
  int socketFd = -1;
  unsigned int sequence = 0;

  bool getRules(int action, QList<Rule *> *rules);
  bool sendRequest(const Command &command);
  bool receiveReply(void *payload, size_t size);
  bool sendRuleCommand(int action, const Rule &rule);
};

#endif
