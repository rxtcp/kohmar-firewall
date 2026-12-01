/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "netlinkmanager.h"

#include <QDebug>
#include <QHostAddress>
#include <chrono>
#include <cstring>
#include <linux/genetlink.h>
#include <memory>
#include <unistd.h>
#include <vector>

namespace {
constexpr int socketTimeoutMs = 250;

bool encodeAddress(const QString &text, __u32 &address, __u32 &flags, __u32 wildcard) {
  if (text == "-") {
    address = 0;
    flags |= wildcard;
    return true;
  }
  bool valid = false;
  address = QHostAddress(text).toIPv4Address(&valid);
  return valid;
}

QString decodeAddress(unsigned int address, bool wildcard) {
  return wildcard ? QStringLiteral("-") : QHostAddress(address).toString();
}

Rule decodeRule(const DynamicRuleFromKernel &packet) {
  return {packet.id_rule, packet.in_out,
          decodeAddress(packet.src_ip, packet.address_flags & ADS_RULE_ANY_SOURCE),
          decodeAddress(packet.dest_ip, packet.address_flags & ADS_RULE_ANY_DESTINATION),
          packet.src_port, packet.dest_port, packet.proto, packet.action, "-", "-"};
}

bool matches(const DynamicRuleFromKernel &rule, const Command &command) {
  return rule.id_rule == command.id_rule && rule.in_out == command.in_out &&
         rule.src_ip == command.src_ip && rule.dest_ip == command.dest_ip &&
         rule.address_flags == command.address_flags && rule.src_port == command.port_src &&
         rule.dest_port == command.port_dest && rule.proto == command.proto && rule.action == command.verdict;
}
} // namespace

NetLinkManager::NetLinkManager() {
  socketFd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC);
  if (socketFd < 0) {
    qWarning() << "Netlink socket:" << strerror(errno);
    return;
  }
  sockaddr_nl local{};
  local.nl_family = AF_NETLINK;
  const timeval timeout{0, socketTimeoutMs * 1000};
  if (bind(socketFd, reinterpret_cast<sockaddr *>(&local), sizeof(local)) < 0 ||
      setsockopt(socketFd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0 ||
      setsockopt(socketFd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) < 0) {
    qWarning() << "Could not initialize Netlink socket:" << strerror(errno);
    close(socketFd);
    socketFd = -1;
  }
}

NetLinkManager::~NetLinkManager() {
  if (socketFd >= 0)
    close(socketFd);
}

bool NetLinkManager::sendAttribute(__u16 family, __u8 command, __u8 version, __u16 attribute,
                                   const void *payload, size_t size) {
  alignas(nlmsghdr) char buffer[NLMSG_HDRLEN + GENL_HDRLEN + NLA_ALIGN(NLA_HDRLEN + sizeof(Command))]{};
  const auto attrSize = NLA_HDRLEN + size;
  const auto length = NLMSG_HDRLEN + GENL_HDRLEN + NLA_ALIGN(attrSize);
  if (socketFd < 0 || length > sizeof(buffer))
    return false;

  auto *header = reinterpret_cast<nlmsghdr *>(buffer);
  header->nlmsg_len = length;
  header->nlmsg_type = family;
  header->nlmsg_flags = NLM_F_REQUEST;
  header->nlmsg_seq = ++sequence;
  auto *generic = reinterpret_cast<genlmsghdr *>(buffer + NLMSG_HDRLEN);
  generic->cmd = command;
  generic->version = version;
  auto *attr = reinterpret_cast<nlattr *>(buffer + NLMSG_HDRLEN + GENL_HDRLEN);
  attr->nla_type = attribute;
  attr->nla_len = attrSize;
  std::memcpy(reinterpret_cast<char *>(attr) + NLA_HDRLEN, payload, size);

  sockaddr_nl destination{};
  destination.nl_family = AF_NETLINK;
  iovec data{buffer, length};
  msghdr message{};
  message.msg_name = &destination;
  message.msg_namelen = sizeof(destination);
  message.msg_iov = &data;
  message.msg_iovlen = 1;
  return sendmsg(socketFd, &message, 0) == static_cast<ssize_t>(length);
}

QByteArray NetLinkManager::receiveAttribute(__u16 family, __u8 command, __u8 version, __u16 attribute) {
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(socketTimeoutMs);
  // A retry can leave the old reply on the socket. Ignore replies for other sequences.
  for (int ignored = 0; ignored < 64 && std::chrono::steady_clock::now() < deadline; ++ignored) {
    alignas(nlmsghdr) char buffer[8192];
    sockaddr_nl sender{};
    iovec data{buffer, sizeof(buffer)};
    msghdr message{};
    message.msg_name = &sender;
    message.msg_namelen = sizeof(sender);
    message.msg_iov = &data;
    message.msg_iovlen = 1;

    const auto length = recvmsg(socketFd, &message, 0);
    if (length < NLMSG_HDRLEN)
      return {};
    if (message.msg_namelen != sizeof(sender) || sender.nl_family != AF_NETLINK || sender.nl_pid != 0)
      continue;

    const auto *header = reinterpret_cast<const nlmsghdr *>(buffer);
    if (header->nlmsg_seq != sequence)
      continue;
    if (message.msg_flags & MSG_TRUNC || header->nlmsg_len > size_t(length))
      return {};
    if (header->nlmsg_type == NLMSG_ERROR) {
      if (header->nlmsg_len >= NLMSG_LENGTH(sizeof(nlmsgerr))) {
        const auto *err = reinterpret_cast<const nlmsgerr *>(buffer + NLMSG_HDRLEN);
        if (err->error == -ENOENT || err->error == -EOPNOTSUPP)
          familyId = 0;
      }
      return {};
    }
    if (header->nlmsg_type != family || header->nlmsg_len < NLMSG_HDRLEN + GENL_HDRLEN)
      return {};
    const auto *generic = reinterpret_cast<const genlmsghdr *>(buffer + NLMSG_HDRLEN);
    if (generic->cmd != command || (version && generic->version != version))
      return {};

    size_t offset = NLMSG_HDRLEN + GENL_HDRLEN;
    while (offset + NLA_HDRLEN <= header->nlmsg_len) {
      const auto *attr = reinterpret_cast<const nlattr *>(buffer + offset);
      if (attr->nla_len < NLA_HDRLEN || attr->nla_len > header->nlmsg_len - offset)
        return {};
      if ((attr->nla_type & NLA_TYPE_MASK) == attribute)
        return QByteArray(buffer + offset + NLA_HDRLEN, attr->nla_len - NLA_HDRLEN);
      offset += NLA_ALIGN(attr->nla_len);
    }
    return {};
  }
  return {};
}

bool NetLinkManager::findFamily() {
  if (familyId)
    return true;
  const char name[] = ADS_GENL_NAME;
  if (!sendAttribute(GENL_ID_CTRL, CTRL_CMD_GETFAMILY, 1, CTRL_ATTR_FAMILY_NAME, name, sizeof(name)))
    return false;
  const auto id = receiveAttribute(GENL_ID_CTRL, CTRL_CMD_NEWFAMILY, 0, CTRL_ATTR_FAMILY_ID);
  __u16 resolved = 0;
  if (id.size() == sizeof(resolved))
    std::memcpy(&resolved, id.constData(), sizeof(resolved));
  if (resolved <= GENL_ID_CTRL)
    return false;
  familyId = resolved;
  return true;
}

bool NetLinkManager::sendRequest(const Command &command) {
  return findFamily() && sendAttribute(familyId, ADS_GENL_REQUEST, ADS_GENL_VERSION,
                                       ADS_GENL_ATTR_COMMAND, &command, sizeof(command));
}

QByteArray NetLinkManager::receiveReply() {
  return receiveAttribute(familyId, ADS_GENL_REQUEST, ADS_GENL_VERSION, ADS_GENL_ATTR_REPLY);
}

bool NetLinkManager::sendCommand(const Command &command) {
  std::lock_guard<std::mutex> lock(exchangeMutex);
  return sendRequest(command) && receiveReply() == QByteArray(1, '\1');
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
    if (!encodeAddress(rule.ip_src, command.src_ip, command.address_flags, ADS_RULE_ANY_SOURCE) ||
        !encodeAddress(rule.ip_dest, command.dest_ip, command.address_flags, ADS_RULE_ANY_DESTINATION)) {
      qWarning() << "Invalid IPv4 address in rule" << rule.id_rule;
      return false;
    }
    if (command.proto == 3 && (command.port_src != -1 || command.port_dest != -1))
      return false;
  }

  std::lock_guard<std::mutex> lock(exchangeMutex);
  bool uncertain = false;
  for (int attempt = 0; attempt < 2; ++attempt) {
    if (!sendRequest(command))
      break;
    const auto result = receiveReply();
    if (result == QByteArray(1, '\1'))
      return true;
    if (result == QByteArray(1, '\0')) {
      if (!uncertain)
        return false;
      break;
    }
    uncertain = true;
  }

  if (uncertain) {
    Command lookup{};
    lookup.action = GET_RULE_COMMAND;
    lookup.id_rule = rule.id_rule;
    if (sendRequest(lookup)) {
      const auto result = receiveReply();
      AdsRuleLookup current{};
      if (result.size() == sizeof(current)) {
        std::memcpy(&current, result.constData(), sizeof(current));
        if (current.found <= 1)
          return action == DELETE_RULE_COMMAND ? current.found == 0 :
                 action == DELETE_MATCHING_RULE_COMMAND ? !current.found || !matches(current.rule, command) :
                 current.found && matches(current.rule, command);
      }
    }
  }
  qWarning() << "Netlink could not confirm command" << action << "for rule" << rule.id_rule;
  return false;
}

bool NetLinkManager::sendRuleToKernel(const Rule *rule) {
  return sendRuleCommand(ADD_RULE_COMMAND, *rule);
}

bool NetLinkManager::deleteRuleFromKernel(const Rule *rule) {
  return sendRuleCommand(DELETE_RULE_COMMAND, *rule);
}

bool NetLinkManager::deleteMatchingRuleFromKernel(const Rule &rule) {
  return sendRuleCommand(DELETE_MATCHING_RULE_COMMAND, rule);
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
  std::lock_guard<std::mutex> lock(exchangeMutex);
  constexpr auto pageHeader = offsetof(AdsRulePage, rules);
  for (int attempt = 0; attempt < 3; ++attempt) {
    Command command{};
    command.action = action;
    std::vector<std::unique_ptr<Rule>> loaded;
    do {
      if (!sendRequest(command))
        return false;
      const auto bytes = receiveReply();
      AdsRulePage page{};
      if (bytes.size() < pageHeader || bytes.size() > sizeof(page))
        return false;
      std::memcpy(&page, bytes.constData(), bytes.size());
      if (!page.generation)
        break;
      if ((command.list_generation && page.generation != command.list_generation) ||
          page.count > ADS_RULES_PER_PAGE ||
          size_t(bytes.size()) != pageHeader + page.count * sizeof(page.rules[0]) ||
          (page.next_offset && (page.count != ADS_RULES_PER_PAGE ||
            page.next_offset <= command.list_offset || page.next_offset - command.list_offset != page.count)))
        return false;

      for (unsigned i = 0; i < page.count; ++i)
        loaded.emplace_back(new Rule(decodeRule(page.rules[i])));
      if (!page.next_offset) {
        for (auto &rule : loaded)
          rules->append(rule.release());
        return true;
      }
      command.list_offset = page.next_offset;
      command.list_generation = page.generation;
    } while (true);
  }
  return false;
}
