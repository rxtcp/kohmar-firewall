#ifndef ADS_NETLINK_CODEC_H
#define ADS_NETLINK_CODEC_H

#include "../../domain/saved_policy.h"
#include "../../../KernelAbi/ads_abi.h"

#include <QByteArray>
#include <linux/netlink.h>
#include <optional>
#ifndef Q_MOC_RUN
#include <span>
#endif
#include <vector>

namespace netlink_codec {

struct AttributeReply {
  QByteArray payload;
  int error = 0;
  bool rediscover = false;
};

std::vector<char> encodeRequest(__u16 family, __u8 command, __u8 version, __u16 attribute,
                                std::span<const std::byte> payload,
                                std::optional<std::span<const char>> rules, unsigned sequence);
AttributeReply decodeReply(std::span<const char> bytes, const nlmsghdr &header, __u16 family, __u8 command,
                           __u8 version, __u16 attribute);

void encodeMatch(const policy::RuleMatch &match, Command &command);
QByteArray encodeSavedRules(const std::vector<policy::SavedRule> &rules);
std::optional<AdsRulePage> decodeRulePage(const QByteArray &bytes, const Command &request, size_t remaining);
std::optional<policy::AppliedRule> decodeAppliedRule(const AdsListedRule &entry, bool saved);

} // namespace netlink_codec

#endif
