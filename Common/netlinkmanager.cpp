/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "netlinkmanager.h"

#include <QDebug>
#include <QHostAddress>
#include <algorithm>
#include <chrono>
#include <cstring>
#include <linux/genetlink.h>
#include <memory>
#include <unistd.h>
#include <vector>

namespace {
constexpr int socketTimeoutMs = 250;

bool staleFamily(int error) {
  return error == ENOENT || error == EOPNOTSUPP || error == EINVAL;
}

bool kernelDenied(int error) {
  return error == EACCES || error == EPERM;
}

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

bool encodeRule(const Rule &rule, Command &command) {
  command.id_rule = rule.id_rule;
  command.in_out = rule.in_out;
  command.port_src = rule.port_src;
  command.port_dest = rule.port_dest;
  command.proto = rule.proto;
  command.verdict = rule.action;
  return (rule.in_out == 1 || rule.in_out == 2) && rule.proto <= 3 && rule.action <= 1 &&
         rule.port_src >= -1 && rule.port_src <= 65535 && rule.port_dest >= -1 && rule.port_dest <= 65535 &&
         (rule.proto != 3 || (rule.port_src == -1 && rule.port_dest == -1)) &&
         encodeAddress(rule.ip_src, command.src_ip, command.address_flags, ADS_RULE_ANY_SOURCE) &&
         encodeAddress(rule.ip_dest, command.dest_ip, command.address_flags, ADS_RULE_ANY_DESTINATION);
}
} // namespace

NetLinkManager::NetLinkManager() {
  openSocket();
}

bool NetLinkManager::openSocket() {
  if (socketFd >= 0)
    return true;
  socketFd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC);
  if (socketFd < 0) {
    qWarning() << "Netlink socket:" << strerror(errno);
    return false;
  }
  sockaddr_nl local{};
  local.nl_family = AF_NETLINK;
  socklen_t addressLength = sizeof(local);
  const timeval timeout{0, socketTimeoutMs * 1000};
  if (bind(socketFd, reinterpret_cast<sockaddr *>(&local), sizeof(local)) < 0 ||
      setsockopt(socketFd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0 ||
      setsockopt(socketFd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) < 0 ||
      getsockname(socketFd, reinterpret_cast<sockaddr *>(&local), &addressLength) < 0) {
    qWarning() << "Could not initialize Netlink socket:" << strerror(errno);
    close(socketFd);
    socketFd = -1;
    return false;
  }
  if (addressLength != sizeof(local) || local.nl_family != AF_NETLINK || !local.nl_pid) {
    qWarning() << "Invalid local Netlink address";
    close(socketFd);
    socketFd = -1;
    return false;
  }
  localPort = local.nl_pid;
  return true;
}

NetLinkManager::~NetLinkManager() {
  if (socketFd >= 0)
    close(socketFd);
}

bool NetLinkManager::sendAttribute(__u16 family, __u8 command, __u8 version, __u16 attribute,
                                   const void *payload, size_t size, const QByteArray *rules) {
  const auto attrSize = NLA_HDRLEN + size;
  const auto rulesSize = rules ? NLA_HDRLEN + size_t(rules->size()) : 0;
  const auto length = NLMSG_HDRLEN + GENL_HDRLEN + NLA_ALIGN(attrSize) + NLA_ALIGN(rulesSize);
  if (socketFd < 0 || attrSize > UINT16_MAX || rulesSize > UINT16_MAX)
    return false;
  std::vector<char> data(length);
  auto *buffer = data.data();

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
  if (rules) {
    auto *ruleAttr = reinterpret_cast<nlattr *>(reinterpret_cast<char *>(attr) + NLA_ALIGN(attrSize));
    ruleAttr->nla_type = ADS_GENL_ATTR_RULES;
    ruleAttr->nla_len = rulesSize;
    if (!rules->isEmpty())
      std::memcpy(reinterpret_cast<char *>(ruleAttr) + NLA_HDRLEN, rules->constData(), rules->size());
  }

  sockaddr_nl destination{};
  destination.nl_family = AF_NETLINK;
  iovec io{buffer, length};
  msghdr message{};
  message.msg_name = &destination;
  message.msg_namelen = sizeof(destination);
  message.msg_iov = &io;
  message.msg_iovlen = 1;
  ssize_t sent;
  do {
    sent = sendmsg(socketFd, &message, 0);
  } while (sent < 0 && errno == EINTR);
  if (sent < 0 && family != GENL_ID_CTRL && staleFamily(errno))
    familyId = 0;
  return sent == static_cast<ssize_t>(length);
}

QByteArray NetLinkManager::receiveAttribute(__u16 family, __u8 command, __u8 version, __u16 attribute) {
  using Clock = std::chrono::steady_clock;
  using namespace std::chrono;
  kernelError = 0;
  const auto deadline = Clock::now() + milliseconds(socketTimeoutMs);
  // A retry can leave the old reply on the socket. Ignore replies for other sequences.
  for (int ignored = 0; ignored < 64; ++ignored) {
    const auto remaining = ceil<microseconds>(deadline - Clock::now()).count();
    if (remaining <= 0)
      break;
    const timeval timeout{remaining / 1000000, remaining % 1000000};
    if (setsockopt(socketFd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0)
      return {};
    alignas(nlmsghdr) char buffer[8192];
    sockaddr_nl sender{};
    iovec data{buffer, sizeof(buffer)};
    msghdr message{};
    message.msg_name = &sender;
    message.msg_namelen = sizeof(sender);
    message.msg_iov = &data;
    message.msg_iovlen = 1;

    const auto length = recvmsg(socketFd, &message, 0);
    if (length < 0 && errno == EINTR)
      continue;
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
        kernelError = -err->error;
        if (family != GENL_ID_CTRL && staleFamily(kernelError))
          familyId = 0;
        if (kernelError > 0)
          qWarning() << "Netlink request:" << strerror(kernelError);
      }
      return {};
    }
    if (header->nlmsg_type != family || header->nlmsg_len < NLMSG_HDRLEN + GENL_HDRLEN) {
      familyId = 0;
      return {};
    }
    const auto *generic = reinterpret_cast<const genlmsghdr *>(buffer + NLMSG_HDRLEN);
    if (generic->cmd != command || (version && generic->version != version)) {
      familyId = 0;
      return {};
    }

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
  if (!openSocket())
    return false;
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

bool NetLinkManager::sendRequest(const Command &command, const QByteArray *rules) {
  return findFamily() && sendAttribute(familyId, ADS_GENL_REQUEST, ADS_GENL_VERSION,
                                       ADS_GENL_ATTR_COMMAND, &command, sizeof(command), rules);
}

QByteArray NetLinkManager::receiveReply() {
  return receiveAttribute(familyId, ADS_GENL_REQUEST, ADS_GENL_VERSION, ADS_GENL_ATTR_REPLY);
}

bool NetLinkManager::sendCommand(const Command &command) {
  std::lock_guard<std::mutex> lock(exchangeMutex);
  if (command.action == PAUSE_COMMAND || command.action == START_COMMAND)
    return sendFilteringCommand(command) == PolicyResult::Applied;
  return sendRequest(command) && receiveReply() == QByteArray(1, '\1');
}

NetLinkManager::PolicyResult NetLinkManager::setFiltering(bool enabled) {
  std::lock_guard<std::mutex> lock(exchangeMutex);
  Command command{};
  command.action = enabled ? START_COMMAND : PAUSE_COMMAND;
  return sendFilteringCommand(command);
}

NetLinkManager::PolicyResult NetLinkManager::sendFilteringCommand(const Command &command) {
  if (sendRequest(command)) {
    const auto response = receiveReply();
    if (response == QByteArray(1, '\1'))
      return PolicyResult::Applied;
    if (response == QByteArray(1, '\0'))
      return PolicyResult::Rejected;
  }
  AdsFirewallState status{};
  if (!readFirewallState(status))
    return PolicyResult::Pending;
  return status.enabled == unsigned(command.action == START_COMMAND) ? PolicyResult::Applied
                                                                     : PolicyResult::Rejected;
}

NetLinkManager::PolicyResult NetLinkManager::sendRuleCommand(int action, const Rule &rule) {
  Command command{};
  command.action = action;
  command.id_rule = rule.id_rule;
  if (action != DELETE_RULE_COMMAND && !encodeRule(rule, command))
    return PolicyResult::Rejected;

  std::lock_guard<std::mutex> lock(exchangeMutex);
  bool uncertain = false;
  for (int attempt = 0; attempt < 2; ++attempt) {
    if (!sendRequest(command))
      break;
    const auto result = receiveReply();
    if (result == QByteArray(1, '\1'))
      return PolicyResult::Applied;
    if (result == QByteArray(1, '\0') || kernelDenied(kernelError)) {
      if (!uncertain)
        return PolicyResult::Rejected;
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
        if (current.found <= 1) {
          const bool applied = action == DELETE_RULE_COMMAND ? !current.found :
              action == DELETE_MATCHING_RULE_COMMAND ? !current.found || !matches(current.rule, command) :
              current.found && matches(current.rule, command);
          return applied ? PolicyResult::Applied : PolicyResult::Rejected;
        }
      }
    }
  }
  qWarning() << "Netlink could not confirm command" << action << "for rule" << rule.id_rule;
  return uncertain ? PolicyResult::Pending : PolicyResult::Rejected;
}

bool NetLinkManager::sendRuleToKernel(const Rule *rule) {
  return sendRuleCommand(ADD_RULE_COMMAND, *rule) == PolicyResult::Applied;
}

NetLinkManager::PolicyResult NetLinkManager::addAutomaticRule(const Rule &rule) {
  return rule.id_rule < 0 ? sendRuleCommand(ADD_RULE_COMMAND, rule) : PolicyResult::Rejected;
}

bool NetLinkManager::deleteRuleFromKernel(const Rule *rule) {
  return sendRuleCommand(DELETE_RULE_COMMAND, *rule) == PolicyResult::Applied;
}

bool NetLinkManager::deleteMatchingRuleFromKernel(const Rule &rule) {
  return removeAutomaticRule(rule) == PolicyResult::Applied;
}

NetLinkManager::PolicyResult NetLinkManager::removeAutomaticRule(const Rule &rule) {
  return sendRuleCommand(DELETE_MATCHING_RULE_COMMAND, rule);
}

bool NetLinkManager::updateRuleInKernel(const Rule *rule) {
  return sendRuleCommand(UPDATE_RULE_COMMAND, *rule) == PolicyResult::Applied;
}

bool NetLinkManager::getDynamicRulesFromKernel(QList<Rule *> *rules) {
  return getRules(GET_DYNAMIC_RULES_COMMAND, rules);
}

bool NetLinkManager::getSavedRulesFromKernel(QList<Rule *> *rules) {
  return getRules(GET_SAVED_RULES_COMMAND, rules);
}

bool NetLinkManager::getRules(int action, QList<Rule *> *rules) {
  std::lock_guard<std::mutex> lock(exchangeMutex);
  QList<AdsListedRule> loaded;
  if (!readRules(action, loaded))
    return false;
  for (const auto &entry : loaded) {
    auto rule = decodeRule(entry.rule);
    rule.packetsMatched = (quint64(entry.matched_high) << 32) | entry.matched_low;
    rules->append(new Rule(std::move(rule)));
  }
  return true;
}

bool NetLinkManager::readRules(int action, QList<AdsListedRule> &rules) {
  constexpr auto pageHeader = offsetof(AdsRulePage, rules);
  const size_t maximum = action == GET_SAVED_RULES_COMMAND ? ADS_MAX_SAVED_RULES : ADS_MAX_AUTOMATIC_RULES;
  for (int attempt = 0; attempt < 3; ++attempt) {
    Command command{};
    command.action = action;
    QList<AdsListedRule> loaded;
    do {
      if (!sendRequest(command))
        return false;
      const auto bytes = receiveReply();
      const auto length = static_cast<size_t>(bytes.size());
      AdsRulePage page{};
      if (length < pageHeader || length > sizeof(page))
        return false;
      std::memcpy(&page, bytes.constData(), length);
      if (!page.generation)
        break;
      if ((command.list_generation && page.generation != command.list_generation) ||
          page.count > ADS_RULES_PER_PAGE ||
          size_t(loaded.size()) + page.count > maximum ||
          length != pageHeader + page.count * sizeof(page.rules[0]) ||
          (page.next_offset && (page.count != ADS_RULES_PER_PAGE ||
            page.next_offset <= command.list_offset || page.next_offset - command.list_offset != page.count)))
        return false;

      for (unsigned i = 0; i < page.count; ++i)
        loaded.append(page.rules[i]);
      if (!page.next_offset) {
        rules.swap(loaded);
        return true;
      }
      command.list_offset = page.next_offset;
      command.list_generation = page.generation;
    } while (true);
  }
  return false;
}

bool NetLinkManager::readFirewallState(AdsFirewallState &state) {
  Command command{};
  command.action = GET_FIREWALL_STATE_COMMAND;
  if (!sendRequest(command))
    return false;
  const auto bytes = receiveReply();
  if (bytes.size() != sizeof(state))
    return false;
  std::memcpy(&state, bytes.constData(), sizeof(state));
  return state.enabled <= 1 && state.configured <= 1 && state.policy_ready <= 1 && state.hooks_active <= 1;
}

bool NetLinkManager::getFirewallState(AdsFirewallState &state) {
  std::lock_guard<std::mutex> lock(exchangeMutex);
  return readFirewallState(state);
}

NetLinkManager::PolicyResult NetLinkManager::replaceSavedRules(QList<Rule> rules) {
  if (rules.size() > ADS_MAX_SAVED_RULES)
    return PolicyResult::Rejected;
  std::sort(rules.begin(), rules.end(), [](const Rule &a, const Rule &b) {
    return std::pair{a.priority > 0 ? a.priority : a.id_rule, a.id_rule} <
           std::pair{b.priority > 0 ? b.priority : b.id_rule, b.id_rule};
  });
  QByteArray payload;
  payload.reserve(rules.size() * sizeof(DynamicRuleFromKernel));
  for (const auto &rule : rules) {
    Command encoded{};
    if (rule.id_rule <= 0 || !encodeRule(rule, encoded))
      return PolicyResult::Rejected;
    const DynamicRuleFromKernel entry{
      rule.id_rule, encoded.in_out, encoded.src_ip, encoded.port_src,
      encoded.dest_ip, encoded.port_dest, encoded.proto, encoded.verdict, encoded.address_flags,
    };
    payload.append(reinterpret_cast<const char *>(&entry), sizeof(entry));
  }

  std::lock_guard<std::mutex> lock(exchangeMutex);
  Command command{};
  command.action = REPLACE_SAVED_RULES_COMMAND;
  bool uncertain = false;
  for (int attempt = 0; attempt < 2; ++attempt) {
    if (!sendRequest(command, &payload))
      continue;
    const auto response = receiveReply();
    if (response == QByteArray(1, '\1'))
      return PolicyResult::Applied;
    if (response == QByteArray(1, '\0') || kernelDenied(kernelError)) {
      if (!uncertain)
        return PolicyResult::Rejected;
      break;
    }
    uncertain = true;
  }
  QList<AdsListedRule> current;
  AdsFirewallState state{};
  if (uncertain && readFirewallState(state) && readRules(GET_SAVED_RULES_COMMAND, current) &&
      state.policy_ready && state.owner_port == localPort && current.size() == rules.size()) {
    QByteArray observed;
    observed.reserve(payload.size());
    for (const auto &entry : current)
      observed.append(reinterpret_cast<const char *>(&entry.rule), sizeof(entry.rule));
    if (observed == payload)
      return PolicyResult::Applied;
  }
  return PolicyResult::Pending;
}
