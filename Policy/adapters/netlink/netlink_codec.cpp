/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "netlink_codec.h"

#include <cstring>
#include <linux/genetlink.h>

namespace netlink_codec {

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

QByteArray encodeSavedRules(const std::vector<policy::SavedRule> &rules) {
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

  return payload;
}

std::optional<policy::AppliedRule> decodeAppliedRule(const AdsListedRule &entry, bool saved) {
  const auto &packet = entry.rule;
  const bool validId = saved ? packet.id_rule > 0 : packet.id_rule < 0;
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
  return policy::AppliedRule{
      {packet.id_rule}, match, (std::uint64_t(entry.matched_high) << 32) | entry.matched_low};
}

} // namespace netlink_codec
