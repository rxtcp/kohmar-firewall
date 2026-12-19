/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "netlink_codec.h"

#include <cerrno>
#include <cstring>
#include <linux/genetlink.h>
#include <limits>
#include <utility>

namespace netlink_codec {
namespace {
constexpr std::size_t attributeHeaderSize = sizeof(nlattr);
static_assert(attributeHeaderSize % NLA_ALIGNTO == 0);

constexpr std::size_t alignedAttributeSize(std::size_t length) {
  constexpr std::size_t paddingMask = NLA_ALIGNTO - 1;
  return (length + paddingMask) & ~paddingMask;
}
} // namespace

void encodeMatch(const policy::RuleMatch &match, Command &command) {
  command.in_out = std::to_underlying(match.direction);
  command.src_ip = match.source.value_or(0);
  command.dest_ip = match.destination.value_or(0);
  command.address_flags = (match.source ? 0u : ADS_RULE_ANY_SOURCE) |
                          (match.destination ? 0u : ADS_RULE_ANY_DESTINATION) |
                          ((32u - match.sourcePrefix) << ADS_RULE_SOURCE_SHIFT) |
                          ((32u - match.destinationPrefix) << ADS_RULE_DESTINATION_SHIFT) |
                          (match.enabled ? 0u : ADS_RULE_DISABLED);
  command.port_src = match.sourcePort ? *match.sourcePort : -1;
  command.port_dest = match.destinationPort ? *match.destinationPort : -1;
  command.proto = std::to_underlying(match.protocol);
  command.verdict = std::to_underlying(match.verdict);
}

std::vector<char> encodeRequest(__u16 family, __u8 command, __u8 version, __u16 attribute,
                                std::span<const std::byte> payload,
                                std::optional<std::span<const char>> rules, unsigned sequence) {
  constexpr auto maximumPayload = std::numeric_limits<__u16>::max() - attributeHeaderSize;
  if (payload.size() > maximumPayload || (rules && rules->size() > maximumPayload))
    return {};
  const auto attrSize = attributeHeaderSize + payload.size();
  const auto rulesSize = rules ? attributeHeaderSize + rules->size() : 0;
  const auto length =
      NLMSG_HDRLEN + GENL_HDRLEN + alignedAttributeSize(attrSize) + alignedAttributeSize(rulesSize);
  if (!std::in_range<__u32>(length))
    return {};
  std::vector<char> data(length);
  auto *buffer = data.data();

  auto *header = reinterpret_cast<nlmsghdr *>(buffer);
  header->nlmsg_len = static_cast<__u32>(length);
  header->nlmsg_type = family;
  header->nlmsg_flags = NLM_F_REQUEST;
  header->nlmsg_seq = sequence;
  auto *generic = reinterpret_cast<genlmsghdr *>(buffer + NLMSG_HDRLEN);
  generic->cmd = command;
  generic->version = version;
  auto *attr = reinterpret_cast<nlattr *>(buffer + NLMSG_HDRLEN + GENL_HDRLEN);
  attr->nla_type = attribute;
  attr->nla_len = static_cast<__u16>(attrSize);
  if (!payload.empty())
    std::memcpy(reinterpret_cast<char *>(attr) + attributeHeaderSize, payload.data(), payload.size());
  if (rules) {
    auto *ruleAttr =
        reinterpret_cast<nlattr *>(reinterpret_cast<char *>(attr) + alignedAttributeSize(attrSize));
    ruleAttr->nla_type = ADS_GENL_ATTR_RULES;
    ruleAttr->nla_len = static_cast<__u16>(rulesSize);
    if (!rules->empty())
      std::memcpy(reinterpret_cast<char *>(ruleAttr) + attributeHeaderSize, rules->data(), rules->size());
  }

  return data;
}

AttributeReply decodeReply(std::span<const char> bytes, const nlmsghdr &header, __u16 family, __u8 command,
                           __u8 version, __u16 attribute) {
  if (header.nlmsg_len > bytes.size())
    return {};
  const auto message = bytes.first(header.nlmsg_len);
  if (header.nlmsg_type == NLMSG_ERROR) {
    if (header.nlmsg_len < NLMSG_LENGTH(sizeof(nlmsgerr)))
      return {};
    nlmsgerr error{};
    std::memcpy(&error, message.data() + NLMSG_HDRLEN, sizeof(error));
    return {.payload = {},
            .error =
                error.error <= 0 && error.error != std::numeric_limits<int>::min() ? -error.error : EPROTO};
  }
  if (header.nlmsg_type != family || header.nlmsg_len < NLMSG_HDRLEN + GENL_HDRLEN)
    return {.payload = {}, .rediscover = true};
  genlmsghdr generic{};
  std::memcpy(&generic, message.data() + NLMSG_HDRLEN, sizeof(generic));
  if (generic.cmd != command || (version && generic.version != version))
    return {.payload = {}, .rediscover = true};

  size_t offset = NLMSG_HDRLEN + GENL_HDRLEN;
  while (offset + attributeHeaderSize <= message.size()) {
    nlattr attr{};
    std::memcpy(&attr, message.data() + offset, sizeof(attr));
    if (attr.nla_len < attributeHeaderSize || attr.nla_len > message.size() - offset)
      return {};
    if ((attr.nla_type & NLA_TYPE_MASK) == attribute)
      return {QByteArray(message.data() + offset + attributeHeaderSize,
                         static_cast<int>(attr.nla_len - attributeHeaderSize))};
    offset += alignedAttributeSize(attr.nla_len);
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
  if (rules.size() > policy::SavedPolicy::ruleLimit)
    return {};
  const auto bytes = static_cast<int>(rules.size() * sizeof(DynamicRuleFromKernel));
  payload.reserve(bytes);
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
  if (!validId || (packet.address_flags & ~ADS_RULE_FLAGS) ||
      ((packet.address_flags & ADS_RULE_ANY_SOURCE) && packet.src_ip) ||
      ((packet.address_flags & ADS_RULE_ANY_DESTINATION) && packet.dest_ip) || packet.src_port < -1 ||
      packet.src_port > 65535 || packet.dest_port < -1 || packet.dest_port > 65535)
    return std::nullopt;
  const policy::RuleMatch match{
      static_cast<policy::Direction>(packet.in_out),
      packet.address_flags & ADS_RULE_ANY_SOURCE ? std::nullopt : std::optional{packet.src_ip},
      packet.address_flags & ADS_RULE_ANY_DESTINATION ? std::nullopt : std::optional{packet.dest_ip},
      packet.src_port == -1 ? std::nullopt : std::optional<std::uint16_t>(packet.src_port),
      packet.dest_port == -1 ? std::nullopt : std::optional<std::uint16_t>(packet.dest_port),
      static_cast<policy::Protocol>(packet.proto),
      static_cast<policy::Verdict>(packet.action),
      32u - ADS_RULE_HOST_BITS(packet.address_flags, ADS_RULE_SOURCE_SHIFT),
      32u - ADS_RULE_HOST_BITS(packet.address_flags, ADS_RULE_DESTINATION_SHIFT),
      !(packet.address_flags & ADS_RULE_DISABLED)};
  if (!match.valid())
    return std::nullopt;
  return policy::AppliedRule{
      {packet.id_rule}, match, (std::uint64_t(entry.matched_high) << 32) | entry.matched_low};
}

} // namespace netlink_codec
