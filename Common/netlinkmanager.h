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
  NetLinkManager();
  ~NetLinkManager();
  NetLinkManager(const NetLinkManager &) = delete;
  NetLinkManager &operator=(const NetLinkManager &) = delete;

  bool sendCommand(const Command &command);
  bool sendRuleToKernel(const Rule *rule);
  bool deleteRuleFromKernel(const Rule *rule);
  bool deleteMatchingRuleFromKernel(const Rule &rule);
  bool updateRuleInKernel(const Rule *rule);
  bool getSavedRulesFromKernel(QList<Rule *> *rules);
  bool getDynamicRulesFromKernel(QList<Rule *> *rules);

private:
  int socketFd = -1;
  unsigned int sequence = 0;
  __u16 familyId = 0;
  std::mutex exchangeMutex;

  bool getRules(int action, QList<Rule *> *rules);
  bool findFamily();
  bool sendAttribute(__u16 family, __u8 command, __u8 version, __u16 attribute,
                     const void *payload, size_t size);
  QByteArray receiveAttribute(__u16 family, __u8 command, __u8 version, __u16 attribute);
  bool sendRequest(const Command &command);
  QByteArray receiveReply();
  bool sendRuleCommand(int action, const Rule &rule);
};

#endif
