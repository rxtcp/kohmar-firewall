/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "netlinkmanager.h"
#include "netlink_codec.h"
#include "../../domain/automatic_rule_set.h"

#include <QDebug>
#include <QScopedValueRollback>
#include <algorithm>
#include <chrono>
#include <cstring>
#include <linux/genetlink.h>
#include <memory>
#include <unistd.h>
#include <utility>
#include <vector>

namespace {
static_assert(ADS_MAX_SAVED_RULES == policy::SavedPolicy::ruleLimit);

constexpr int socketTimeoutMs = 250;
constexpr auto policyExchangeBudget = std::chrono::seconds(2);
using Clock = std::chrono::steady_clock;
using Stage = policy::PublicationStage;
using Reason = policy::PublicationReason;

bool setTimeout(int socket, int option, Clock::time_point deadline) {
  const auto remaining = std::chrono::ceil<std::chrono::microseconds>(deadline - Clock::now()).count();
  if (remaining <= 0) {
    errno = ETIMEDOUT;
    return false;
  }
  const timeval timeout{remaining / 1000000, remaining % 1000000};
  return setsockopt(socket, SOL_SOCKET, option, &timeout, sizeof(timeout)) == 0;
}

policy::FilterState filterState(const AdsFirewallState &state) {
  return {state.configured != 0, state.enabled != 0, state.policy_ready != 0, state.hooks_active != 0};
}

std::optional<policy::AppliedPolicy> decodeListedRules(const QList<AdsListedRule> &listed, bool saved) {
  policy::AppliedPolicy result;
  result.reserve(static_cast<std::size_t>(listed.size()));
  for (const auto &entry : listed) {
    const auto decoded = netlink_codec::decodeAppliedRule(entry, saved);
    if (!decoded)
      return std::nullopt;
    result.push_back(*decoded);
  }
  return result;
}

bool staleFamily(int error) {
  return error == ENOENT || error == EOPNOTSUPP || error == EINVAL;
}

bool kernelDenied(int error) {
  return error == EACCES || error == EPERM;
}

bool matches(const DynamicRuleFromKernel &rule, const Command &command) {
  return rule.id_rule == command.id_rule && rule.in_out == command.in_out &&
         rule.src_ip == command.src_ip && rule.dest_ip == command.dest_ip &&
         rule.address_flags == command.address_flags && rule.src_port == command.port_src &&
         rule.dest_port == command.port_dest && rule.proto == command.proto && rule.action == command.verdict;
}

} // namespace

NetLinkManager::NetLinkManager() { openSocket(); }

bool NetLinkManager::openSocket() {
  if (socketFd >= 0)
    return true;
  socketFd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC);
  if (socketFd < 0) {
    transportError = errno;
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
    transportError = errno;
    qWarning() << "Could not initialize Netlink socket:" << strerror(errno);
    close(socketFd);
    socketFd = -1;
    return false;
  }
  if (addressLength != sizeof(local) || local.nl_family != AF_NETLINK || !local.nl_pid) {
    transportError = EPROTO;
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
                                   std::span<const std::byte> payload, const QByteArray *rules) {
  if (socketFd < 0)
    return false;
  std::optional<std::span<const char>> ruleBytes;
  if (rules)
    ruleBytes.emplace(rules->constData(), static_cast<std::size_t>(rules->size()));
  auto data =
      netlink_codec::encodeRequest(family, command, version, attribute, payload, ruleBytes, sequence + 1);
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
  const auto deadline = std::min(exchangeDeadline, Clock::now() + std::chrono::milliseconds(socketTimeoutMs));
  do {
    if (!setTimeout(socketFd, SO_SNDTIMEO, deadline)) {
      transportError = errno;
      return false;
    }
    sent = sendmsg(socketFd, &message, 0);
  } while (sent < 0 && errno == EINTR);
  if (sent < 0)
    transportError = errno;
  if (sent < 0 && family != GENL_ID_CTRL && staleFamily(errno))
    familyId = 0;
  return sent == static_cast<ssize_t>(data.size());
}

QByteArray NetLinkManager::receiveAttribute(__u16 family, __u8 command, __u8 version, __u16 attribute) {
  kernelError = 0;
  const auto deadline = std::min(exchangeDeadline, Clock::now() + std::chrono::milliseconds(socketTimeoutMs));
  // A retry can leave the old reply on the socket. Ignore replies for other sequences.
  for (int ignored = 0; ignored < 64; ++ignored) {
    if (!setTimeout(socketFd, SO_RCVTIMEO, deadline)) {
      transportError = errno;
      return {};
    }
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
    if (length < NLMSG_HDRLEN || Clock::now() >= exchangeDeadline) {
      transportError = length < 0 ? errno : (length < NLMSG_HDRLEN ? EPROTO : ETIMEDOUT);
      return {};
    }
    if (message.msg_namelen != sizeof(sender) || sender.nl_family != AF_NETLINK || sender.nl_pid != 0)
      continue;

    const auto available = static_cast<std::size_t>(length);
    if (available > sizeof(buffer))
      return {};
    const auto bytes = std::span(buffer).first(available);
    nlmsghdr header{};
    std::memcpy(&header, bytes.data(), sizeof(header));
    if (header.nlmsg_seq != sequence)
      continue;
    if (message.msg_flags & MSG_TRUNC)
      return {};
    auto reply = netlink_codec::decodeReply(bytes, header, family, command, version, attribute);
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
  if (!sendAttribute(GENL_ID_CTRL, CTRL_CMD_GETFAMILY, 1, CTRL_ATTR_FAMILY_NAME,
                     std::as_bytes(std::span(name))))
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
  transportError = 0;
  kernelError = 0;
  return findFamily() && sendAttribute(familyId, ADS_GENL_REQUEST, ADS_GENL_VERSION, ADS_GENL_ATTR_COMMAND,
                                       std::as_bytes(std::span(&command, 1)), rules);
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
  command.action = enabled ? ENABLE_PROTECTION_COMMAND : PAUSE_COMMAND;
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
  if (command.action == ENABLE_PROTECTION_COMMAND)
    return status.configured && status.enabled && status.policy_ready && status.hooks_active
               ? PolicyResult::Applied
               : PolicyResult::Rejected;
  return status.enabled == unsigned(command.action == START_COMMAND) ? PolicyResult::Applied
                                                                     : PolicyResult::Rejected;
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
          const bool applied = action == DELETE_MATCHING_RULE_COMMAND
                                   ? !current.found || !matches(current.rule, command)
                                   : current.found && matches(current.rule, command);
          return applied ? PolicyResult::Applied : PolicyResult::Rejected;
        }
      }
    }
  }
  qWarning() << "Netlink could not confirm command" << action << "for rule" << command.id_rule;
  return uncertain ? PolicyResult::Pending : PolicyResult::Rejected;
}

NetLinkManager::PolicyResult NetLinkManager::changeAutomaticRule(int action, const policy::AutomaticRule &rule) {
  if (rule.id.value >= 0 || !rule.match.valid())
    return PolicyResult::Rejected;
  Command command{};
  command.action = action;
  command.id_rule = rule.id.value;
  netlink_codec::encodeMatch(rule.match, command);
  return sendRuleCommand(command);
}

NetLinkManager::PolicyResult NetLinkManager::addAutomaticRule(const policy::AutomaticRule &rule) {
  return changeAutomaticRule(ADD_RULE_COMMAND, rule);
}

NetLinkManager::PolicyResult NetLinkManager::removeAutomaticRule(const policy::AutomaticRule &rule) {
  return changeAutomaticRule(DELETE_MATCHING_RULE_COMMAND, rule);
}

bool NetLinkManager::clearAutomaticRules() {
  Command command{};
  command.action = CLEAR_AUTOMATIC_RULES_COMMAND;
  return sendCommand(command);
}

std::optional<policy::AppliedPolicy> NetLinkManager::readAppliedPolicy() {
  return readAppliedRules(GET_SAVED_RULES_COMMAND);
}

std::optional<policy::AppliedPolicy> NetLinkManager::readAutomaticPolicy() {
  return readAppliedRules(GET_DYNAMIC_RULES_COMMAND);
}

std::optional<policy::AppliedPolicy> NetLinkManager::readAppliedRules(int action) {
  std::lock_guard<std::mutex> lock(exchangeMutex);
  QScopedValueRollback budget(exchangeDeadline, Clock::now() + policyExchangeBudget);
  QList<AdsListedRule> loaded;
  if (!readRules(action, loaded))
    return std::nullopt;

  return decodeListedRules(loaded, action == GET_SAVED_RULES_COMMAND);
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
      const auto page =
          netlink_codec::decodeRulePage(receiveReply(), command, maximum - size_t(loaded.size()));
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
  return filterState(state);
}

NetLinkManager::PolicyResult NetLinkManager::publishSavedPolicy(const policy::SavedPolicy &snapshot) {
  return publishSavedPolicyWithStatus(snapshot).status;
}

policy::PolicyObservation NetLinkManager::inspectSavedPolicy() {
  std::lock_guard lock(exchangeMutex);
  QScopedValueRollback budget(exchangeDeadline, Clock::now() + policyExchangeBudget);
  AdsFirewallState before{}, after{};
  if (!readFirewallState(before))
    return {};
  QList<AdsListedRule> listed;
  if (!readRules(GET_SAVED_RULES_COMMAND, listed) || !readFirewallState(after))
    return {filterState(before), std::nullopt};
  if (before.owner_port != after.owner_port || before.enabled != after.enabled ||
      before.policy_ready != after.policy_ready || before.configured != after.configured ||
      before.hooks_active != after.hooks_active)
    return {filterState(after), std::nullopt};
  return {filterState(after), decodeListedRules(listed, true)};
}

policy::PublicationReport NetLinkManager::publishSavedPolicyWithStatus(const policy::SavedPolicy &snapshot) {
  const auto issue = [](PolicyResult status, Stage stage, Reason reason, int error = 0) {
    return policy::PublicationReport{status, policy::PublicationIssue{stage, reason, error}};
  };
  const auto &rules = snapshot.rules();
  if (rules.size() > ADS_MAX_SAVED_RULES)
    return issue(PolicyResult::Rejected, Stage::Encode, Reason::InvalidSnapshot);
  const auto payload = netlink_codec::encodeSavedRules(rules);

  std::lock_guard<std::mutex> lock(exchangeMutex);
  QScopedValueRollback budget(exchangeDeadline, Clock::now() + policyExchangeBudget);
  Command command{};
  command.action = REPLACE_SAVED_RULES_COMMAND;
  bool uncertain = false;
  for (int attempt = 0; attempt < 2; ++attempt) {
    if (!sendRequest(command, &payload))
      continue;
    const auto response = receiveReply();
    if (response == QByteArray(1, '\1'))
      return {PolicyResult::Applied};
    if (response == QByteArray(1, '\0') || kernelDenied(kernelError)) {
      if (!uncertain)
        return issue(PolicyResult::Rejected, Stage::Acknowledge, Reason::KernelRejected, kernelError);
      break;
    }
    uncertain = true;
  }
  if (!uncertain) {
    return issue(PolicyResult::Pending, Stage::Send,
                 Clock::now() >= exchangeDeadline ? Reason::DeadlineExceeded : Reason::TransportUnavailable,
                 transportError ? transportError : kernelError);
  }
  QList<AdsListedRule> current;
  AdsFirewallState state{};
  if (readFirewallState(state) && readRules(GET_SAVED_RULES_COMMAND, current)) {
    if (state.owner_port != localPort)
      return issue(PolicyResult::Pending, Stage::Readback, Reason::OwnerChanged);
    QByteArray observed;
    if (state.policy_ready && size_t(current.size()) == rules.size()) {
      observed.reserve(payload.size());
      for (const auto &entry : current)
        observed.append(reinterpret_cast<const char *>(&entry.rule), sizeof(entry.rule));
      AdsFirewallState after{};
      if (observed == payload && readFirewallState(after)) {
        if (after.owner_port != localPort)
          return issue(PolicyResult::Pending, Stage::Readback, Reason::OwnerChanged);
        if (after.policy_ready)
          return {PolicyResult::Applied};
      }
    }
  }
  return issue(PolicyResult::Pending, Stage::Readback,
               Clock::now() >= exchangeDeadline ? Reason::DeadlineExceeded : Reason::UnconfirmedSnapshot,
               transportError ? transportError : kernelError);
}
