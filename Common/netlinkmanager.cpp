/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "netlinkmanager.h"
#include "../Policy/domain/automatic_rule_set.h"
#include "policy_rule.h"

#include <QDebug>
#include <QHostAddress>
#include <chrono>
#include <cstring>
#include <linux/genetlink.h>
#include <memory>
#include <unistd.h>
#include <utility>
#include <vector>

namespace {
constexpr int socketTimeoutMs = 250;

bool staleFamily(int error) {
  return error == ENOENT || error == EOPNOTSUPP || error == EINVAL;
}

bool kernelDenied(int error) {
  return error == EACCES || error == EPERM;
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

void encodeMatch(const policy::RuleMatch &match, Command &command) {
  command.in_out = static_cast<unsigned>(match.direction);
  command.src_ip = match.source.value_or(0);
  command.dest_ip = match.destination.value_or(0);
  command.address_flags =
      (match.source ? 0u : ADS_RULE_ANY_SOURCE) | (match.destination ? 0u : ADS_RULE_ANY_DESTINATION);
  command.port_src = match.sourcePort ? *match.sourcePort : -1;
  command.port_dest = match.destinationPort ? *match.destinationPort : -1;
  command.proto = static_cast<unsigned>(match.protocol);
  command.verdict = static_cast<unsigned>(match.verdict);
}

bool encodeRule(const Rule &rule, Command &command) {
  const auto match = parseRuleMatch(rule);
  if (!match)
    return false;
  command.id_rule = rule.id_rule;
  encodeMatch(*match, command);
  return true;
}

std::vector<char> encodeRequest(__u16 family, __u8 command, __u8 version, __u16 attribute,
                                const void *payload, size_t size, const QByteArray *rules,
                                unsigned sequence) {
  const auto attrSize = NLA_HDRLEN + size;
  const auto rulesSize = rules ? NLA_HDRLEN + size_t(rules->size()) : 0;
  const auto length = NLMSG_HDRLEN + GENL_HDRLEN + NLA_ALIGN(attrSize) + NLA_ALIGN(rulesSize);
  if (attrSize > UINT16_MAX || rulesSize > UINT16_MAX)
    return {};
  std::vector<char> data(length);
  auto *buffer = data.data();

  auto *header = reinterpret_cast<nlmsghdr *>(buffer);
  header->nlmsg_len = length;
  header->nlmsg_type = family;
  header->nlmsg_flags = NLM_F_REQUEST;
  header->nlmsg_seq = sequence;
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

  return data;
}

struct AttributeReply {
  QByteArray payload;
  int error = 0;
  bool rediscover = false;
};

AttributeReply decodeReply(const char *buffer, const nlmsghdr &header, __u16 family, __u8 command,
                           __u8 version, __u16 attribute) {
  if (header.nlmsg_type == NLMSG_ERROR) {
    if (header.nlmsg_len < NLMSG_LENGTH(sizeof(nlmsgerr)))
      return {};
    const auto *error = reinterpret_cast<const nlmsgerr *>(buffer + NLMSG_HDRLEN);
    return {.payload = {}, .error = -error->error};
  }
  if (header.nlmsg_type != family || header.nlmsg_len < NLMSG_HDRLEN + GENL_HDRLEN)
    return {.payload = {}, .rediscover = true};
  const auto *generic = reinterpret_cast<const genlmsghdr *>(buffer + NLMSG_HDRLEN);
  if (generic->cmd != command || (version && generic->version != version))
    return {.payload = {}, .rediscover = true};

  size_t offset = NLMSG_HDRLEN + GENL_HDRLEN;
  while (offset + NLA_HDRLEN <= header.nlmsg_len) {
    const auto *attr = reinterpret_cast<const nlattr *>(buffer + offset);
    if (attr->nla_len < NLA_HDRLEN || attr->nla_len > header.nlmsg_len - offset)
      return {};
    if ((attr->nla_type & NLA_TYPE_MASK) == attribute)
      return {QByteArray(buffer + offset + NLA_HDRLEN, attr->nla_len - NLA_HDRLEN)};
    offset += NLA_ALIGN(attr->nla_len);
  }
  return {};
}

std::optional<AdsRulePage> decodeRulePage(const QByteArray &bytes, const Command &request, size_t remaining) {
  constexpr auto pageHeader = offsetof(AdsRulePage, rules);
  const auto length = static_cast<size_t>(bytes.size());
  AdsRulePage page{};
  if (length < pageHeader || length > sizeof(page))
    return std::nullopt;
  std::memcpy(&page, bytes.constData(), length);
  if (!page.generation)
    return page;
  if ((request.list_generation && page.generation != request.list_generation) ||
      page.count > ADS_RULES_PER_PAGE || page.count > remaining ||
      length != pageHeader + page.count * sizeof(page.rules[0]) ||
      (page.next_offset && (page.count != ADS_RULES_PER_PAGE || page.next_offset <= request.list_offset ||
                            page.next_offset - request.list_offset != page.count)))
    return std::nullopt;
  return page;
}
} // namespace

NetLinkManager::NetLinkManager() { openSocket(); }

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
  if (socketFd < 0)
    return false;
  auto data = encodeRequest(family, command, version, attribute, payload, size, rules, sequence + 1);
  if (data.empty())
    return false;
  ++sequence;

  sockaddr_nl destination{};
  destination.nl_family = AF_NETLINK;
  iovec io{data.data(), data.size()};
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
  return sent == static_cast<ssize_t>(data.size());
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
    auto reply = decodeReply(buffer, *header, family, command, version, attribute);
    kernelError = reply.error;
    if (reply.rediscover || (family != GENL_ID_CTRL && staleFamily(kernelError)))
      familyId = 0;
    if (kernelError > 0)
      qWarning() << "Netlink request:" << strerror(kernelError);
    return std::move(reply.payload);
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
  return sendRuleCommand(command);
}

NetLinkManager::PolicyResult NetLinkManager::sendRuleCommand(const Command &command) {
  const int action = command.action;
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
    lookup.id_rule = command.id_rule;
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
  qWarning() << "Netlink could not confirm command" << action << "for rule" << command.id_rule;
  return uncertain ? PolicyResult::Pending : PolicyResult::Rejected;
}

bool NetLinkManager::sendRuleToKernel(const Rule *rule) {
  return sendRuleCommand(ADD_RULE_COMMAND, *rule) == PolicyResult::Applied;
}

NetLinkManager::PolicyResult NetLinkManager::changeAutomaticRule(int action, const policy::AutomaticRule &rule) {
  if (rule.id.value >= 0 || !rule.match.valid())
    return PolicyResult::Rejected;
  Command command{};
  command.action = action;
  command.id_rule = rule.id.value;
  encodeMatch(rule.match, command);
  return sendRuleCommand(command);
}

NetLinkManager::PolicyResult NetLinkManager::addAutomaticRule(const policy::AutomaticRule &rule) {
  return changeAutomaticRule(ADD_RULE_COMMAND, rule);
}

bool NetLinkManager::deleteRuleFromKernel(const Rule *rule) {
  return sendRuleCommand(DELETE_RULE_COMMAND, *rule) == PolicyResult::Applied;
}

bool NetLinkManager::deleteMatchingRuleFromKernel(const Rule &rule) {
  return sendRuleCommand(DELETE_MATCHING_RULE_COMMAND, rule) == PolicyResult::Applied;
}

NetLinkManager::PolicyResult NetLinkManager::removeAutomaticRule(const policy::AutomaticRule &rule) {
  return changeAutomaticRule(DELETE_MATCHING_RULE_COMMAND, rule);
}

bool NetLinkManager::clearAutomaticRules() {
  Command command{};
  command.action = CLEAR_AUTOMATIC_RULES_COMMAND;
  return sendCommand(command);
}

bool NetLinkManager::updateRuleInKernel(const Rule *rule) {
  return sendRuleCommand(UPDATE_RULE_COMMAND, *rule) == PolicyResult::Applied;
}

bool NetLinkManager::getDynamicRulesFromKernel(QList<Rule *> *rules) {
  return getRules(GET_DYNAMIC_RULES_COMMAND, rules);
}

bool NetLinkManager::getSavedRulesFromKernel(QList<Rule *> *rules) {
  const auto applied = readAppliedPolicy();
  if (!applied)
    return false;
  for (const auto &rule : *applied)
    rules->append(new Rule(presentAppliedRule(rule)));
  return true;
}

std::optional<policy::AppliedPolicy> NetLinkManager::readAppliedPolicy() {
  return readAppliedRules(GET_SAVED_RULES_COMMAND);
}

std::optional<policy::AppliedPolicy> NetLinkManager::readAutomaticPolicy() {
  return readAppliedRules(GET_DYNAMIC_RULES_COMMAND);
}

std::optional<policy::AppliedPolicy> NetLinkManager::readAppliedRules(int action) {
  std::lock_guard<std::mutex> lock(exchangeMutex);
  QList<AdsListedRule> loaded;
  if (!readRules(action, loaded))
    return std::nullopt;

  policy::AppliedPolicy result;
  result.reserve(loaded.size());
  for (const auto &entry : loaded) {
    const auto &packet = entry.rule;
    const bool validId = action == GET_SAVED_RULES_COMMAND ? packet.id_rule > 0 : packet.id_rule < 0;
    if (!validId || packet.src_port < -1 || packet.src_port > 65535 || packet.dest_port < -1 ||
        packet.dest_port > 65535)
      return std::nullopt;
    const policy::RuleMatch match{
        static_cast<policy::Direction>(packet.in_out),
        packet.address_flags & ADS_RULE_ANY_SOURCE ? std::nullopt : std::optional{packet.src_ip},
        packet.address_flags & ADS_RULE_ANY_DESTINATION ? std::nullopt : std::optional{packet.dest_ip},
        packet.src_port == -1 ? std::nullopt : std::optional<std::uint16_t>(packet.src_port),
        packet.dest_port == -1 ? std::nullopt : std::optional<std::uint16_t>(packet.dest_port),
        static_cast<policy::Protocol>(packet.proto),
        static_cast<policy::Verdict>(packet.action)};
    if (!match.valid())
      return std::nullopt;
    result.push_back({{packet.id_rule}, match, (std::uint64_t(entry.matched_high) << 32) | entry.matched_low});
  }
  return result;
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
  const size_t maximum = action == GET_SAVED_RULES_COMMAND ? ADS_MAX_SAVED_RULES : ADS_MAX_AUTOMATIC_RULES;
  for (int attempt = 0; attempt < 3; ++attempt) {
    Command command{};
    command.action = action;
    QList<AdsListedRule> loaded;
    do {
      if (!sendRequest(command))
        return false;
      const auto page = decodeRulePage(receiveReply(), command, maximum - size_t(loaded.size()));
      if (!page)
        return false;
      if (!page->generation)
        break;

      for (unsigned i = 0; i < page->count; ++i)
        loaded.append(page->rules[i]);
      if (!page->next_offset) {
        rules.swap(loaded);
        return true;
      }
      command.list_offset = page->next_offset;
      command.list_generation = page->generation;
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

std::optional<policy::FilterState> NetLinkManager::readFilterState() {
  AdsFirewallState state{};
  if (!getFirewallState(state))
    return std::nullopt;
  return policy::FilterState{state.configured != 0, state.enabled != 0, state.policy_ready != 0,
                             state.hooks_active != 0};
}

NetLinkManager::PolicyResult NetLinkManager::replaceSavedRules(const QList<Rule> &rules) {
  if (rules.size() > ADS_MAX_SAVED_RULES)
    return PolicyResult::Rejected;
  const auto snapshot = makeSavedPolicy(rules);
  return snapshot ? publishSavedPolicy(*snapshot) : PolicyResult::Rejected;
}

NetLinkManager::PolicyResult NetLinkManager::publishSavedPolicy(const policy::SavedPolicy &snapshot) {
  const auto &rules = snapshot.rules();
  if (rules.size() > ADS_MAX_SAVED_RULES)
    return PolicyResult::Rejected;
  QByteArray payload;
  payload.reserve(rules.size() * sizeof(DynamicRuleFromKernel));
  for (const auto &rule : rules) {
    Command encoded{};
    encodeMatch(rule.match, encoded);
    const DynamicRuleFromKernel entry{
        rule.id.value,     encoded.in_out, encoded.src_ip,  encoded.port_src,      encoded.dest_ip,
        encoded.port_dest, encoded.proto,  encoded.verdict, encoded.address_flags,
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
      state.policy_ready && state.owner_port == localPort && size_t(current.size()) == rules.size()) {
    QByteArray observed;
    observed.reserve(payload.size());
    for (const auto &entry : current)
      observed.append(reinterpret_cast<const char *>(&entry.rule), sizeof(entry.rule));
    if (observed == payload)
      return PolicyResult::Applied;
  }
  return PolicyResult::Pending;
}
