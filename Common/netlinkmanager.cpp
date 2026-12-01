/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "netlinkmanager.h"

#include <QDebug>
#include <QHostAddress>
#include <cerrno>
#include <cstring>
#include <memory>
#include <unistd.h>

namespace {
constexpr size_t maxReplySize = sizeof(DynamicRuleFromKernel);

bool encodeAddress(const QString &text, __u32 &address) {
  if (text == "-") {
    address = 0;
    return true;
  }

  bool valid = false;
  address = QHostAddress(text).toIPv4Address(&valid);
  return valid;
}

QString decodeAddress(unsigned int address) {
  return address == 0 ? QStringLiteral("-") : QHostAddress(address).toString();
}
} // namespace

NetLinkManager::NetLinkManager(int group) {
  socketFd = socket(AF_NETLINK, SOCK_RAW, group);
  if (socketFd < 0) {
    qWarning() << "Netlink socket:" << strerror(errno);
    return;
  }

  sockaddr_nl local{};
  local.nl_family = AF_NETLINK;
  const timeval timeout{0, 250000};
  if (bind(socketFd, reinterpret_cast<sockaddr *>(&local), sizeof(local)) < 0 ||
      setsockopt(socketFd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0) {
    qWarning() << "Could not initialize Netlink socket:" << strerror(errno);
    closeNetlinkSocket();
  }
}

NetLinkManager::~NetLinkManager() { closeNetlinkSocket(); }

void NetLinkManager::closeNetlinkSocket() {
  if (socketFd >= 0) {
    close(socketFd);
    socketFd = -1;
  }
}

bool NetLinkManager::sendRequest(const Command &command) {
  if (socketFd < 0)
    return false;

  alignas(nlmsghdr) char buffer[NLMSG_SPACE(sizeof(Command))]{};
  auto *header = reinterpret_cast<nlmsghdr *>(buffer);
  header->nlmsg_len = NLMSG_LENGTH(sizeof(command));
  header->nlmsg_type = NLMSG_MIN_TYPE;
  header->nlmsg_flags = NLM_F_REQUEST;
  header->nlmsg_seq = ++sequence;
  std::memcpy(NLMSG_DATA(header), &command, sizeof(command));

  sockaddr_nl destination{};
  destination.nl_family = AF_NETLINK;
  iovec data{buffer, header->nlmsg_len};
  msghdr message{};
  message.msg_name = &destination;
  message.msg_namelen = sizeof(destination);
  message.msg_iov = &data;
  message.msg_iovlen = 1;
  return sendmsg(socketFd, &message, 0) == static_cast<ssize_t>(header->nlmsg_len);
}

bool NetLinkManager::receiveReply(void *payload, size_t size) {
  alignas(nlmsghdr) char buffer[NLMSG_SPACE(maxReplySize)]{};
  sockaddr_nl sender{};
  iovec data{buffer, sizeof(buffer)};
  msghdr message{};
  message.msg_name = &sender;
  message.msg_namelen = sizeof(sender);
  message.msg_iov = &data;
  message.msg_iovlen = 1;

  const auto length = recvmsg(socketFd, &message, 0);
  const auto *header = reinterpret_cast<const nlmsghdr *>(buffer);
  if (length < static_cast<ssize_t>(NLMSG_LENGTH(size)) ||
      message.msg_flags & MSG_TRUNC || message.msg_namelen != sizeof(sender) ||
      sender.nl_family != AF_NETLINK || sender.nl_pid != 0 ||
      header->nlmsg_len != NLMSG_LENGTH(size) ||
      header->nlmsg_type != NLMSG_DONE || header->nlmsg_seq != sequence)
    return false;

  std::memcpy(payload, NLMSG_DATA(header), size);
  return true;
}

bool NetLinkManager::sendCommand(const Command &command) {
  unsigned char result = 0;
  return sendRequest(command) && receiveReply(&result, sizeof(result)) && result == 1;
}

bool NetLinkManager::sendRuleCommand(int action, const Rule &rule) {
  Command command{};
  command.action = action;
  command.id_rule = rule.id_rule;
  if (action != DELETE_RULE_COMMAND) {
    command.in_out = rule.in_out;
    command.port_src = rule.port_src;
    command.port_dest = rule.port_dest;
    command.proto = rule.proto;
    command.verdict = rule.action;
    if (!encodeAddress(rule.ip_src, command.src_ip) ||
        !encodeAddress(rule.ip_dest, command.dest_ip)) {
      qWarning() << "Invalid IPv4 address in rule" << rule.id_rule;
      return false;
    }
  }

  // Rule operations are idempotent by ID. A lost reply can follow a successful
  // mutation, so retry the same operation once. A negative acknowledgement is final.
  for (int attempt = 0; attempt < 2; ++attempt) {
    unsigned char result = 0;
    if (!sendRequest(command)) break;
    if (receiveReply(&result, sizeof(result))) {
      if (result == 1) return true;
      break;
    }
  }

  qWarning() << "Netlink did not confirm command" << action << "for rule" << rule.id_rule;
  return false;
}

bool NetLinkManager::sendRuleToKernel(const Rule *rule) {
  return sendRuleCommand(ADD_RULE_COMMAND, *rule);
}

bool NetLinkManager::deleteRuleFromKernel(const Rule *rule) {
  return sendRuleCommand(DELETE_RULE_COMMAND, *rule);
}

bool NetLinkManager::updateRuleInKernel(const Rule *rule) {
  return sendRuleCommand(UPDATE_RULE_COMMAND, *rule);
}

bool NetLinkManager::getDynamicRulesFromKernel(QList<Rule *> *rules) {
  return getRules(GET_DYNAMIC_RULES_COMMAND, rules);
}

bool NetLinkManager::getSavedRulesFromKernel(QList<Rule *> *rules) {
  return getRules(GET_SAVED_RULES_COMMAND, rules);
}

bool NetLinkManager::getRules(int action, QList<Rule *> *rules) {
  Command command{};
  command.action = action;
  int count = 0;
  if (!sendRequest(command) || !receiveReply(&count, sizeof(count)) || count < 0)
    return false;

  QList<Rule *> loaded;
  for (int i = 0; i < count; ++i) {
    DynamicRuleFromKernel packet{};
    if (!receiveReply(&packet, sizeof(packet))) {
      qDeleteAll(loaded);
      return false;
    }
    loaded.append(new Rule{packet.id_rule, packet.in_out, decodeAddress(packet.src_ip),
                           decodeAddress(packet.dest_ip), packet.src_port,
                           packet.dest_port, packet.proto, packet.action, "-", "-"});
  }

  rules->append(loaded);
  return true;
}
