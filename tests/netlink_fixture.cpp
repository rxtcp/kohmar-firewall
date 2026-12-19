#include "netlink_fixture.h"

#include <algorithm>
#include <cstring>
#include <cerrno>
#include <utility>
#include <linux/genetlink.h>
#include <QHostAddress>

namespace {
constexpr int fixtureSocket = 431;
constexpr unsigned short fixtureFamily = 42;
NetlinkFixture *active = nullptr;

bool changesRule(int action) {
    return action == ADD_RULE_COMMAND || action == UPDATE_RULE_COMMAND ||
           action == DELETE_RULE_COMMAND || action == DELETE_MATCHING_RULE_COMMAND;
}

QList<DynamicRuleFromKernel> &ruleList(NetlinkFixture &fixture, const Command &command) {
    const bool dynamic = command.action == GET_DYNAMIC_RULES_COMMAND ||
        (command.action != GET_SAVED_RULES_COMMAND && command.id_rule < 0);
    return dynamic ? fixture.dynamicRules : fixture.savedRules;
}

DynamicRuleFromKernel wireRule(const Command &command) {
    return {command.id_rule, command.in_out, command.src_ip, command.port_src,
            command.dest_ip, command.port_dest, command.proto, command.verdict, command.address_flags};
}

void applyRule(NetlinkFixture &fixture, const Command &command) {
    auto &list = ruleList(fixture, command);
    const auto existing = std::find_if(list.begin(), list.end(), [&](const DynamicRuleFromKernel &rule) {
        return rule.id_rule == command.id_rule;
    });
    const auto expected = wireRule(command);
    if (command.action == ADD_RULE_COMMAND || command.action == UPDATE_RULE_COMMAND) {
        const auto duplicate = [&](DynamicRuleFromKernel rule) {
            if (rule.id_rule == expected.id_rule)
                return false;
            rule.id_rule = expected.id_rule;
            return std::memcmp(&rule, &expected, sizeof(rule)) == 0;
        };
        if (std::any_of(fixture.savedRules.cbegin(), fixture.savedRules.cend(), duplicate) ||
            std::any_of(fixture.dynamicRules.cbegin(), fixture.dynamicRules.cend(), duplicate)) {
            fixture.refused = true;
            return;
        }
    }
    switch (command.action) {
    case ADD_RULE_COMMAND:
        if (existing == list.end()) {
            list.append(expected);
            if (command.id_rule < 0)
                fixture.ownedAutomaticRules.insert(command.id_rule);
        } else if (std::memcmp(&*existing, &expected, sizeof(expected)))
            fixture.refused = true;
        break;
    case UPDATE_RULE_COMMAND:
        if (existing == list.end())
            fixture.refused = true;
        else
            *existing = expected;
        break;
    case DELETE_MATCHING_RULE_COMMAND:
        if (existing == list.end() || std::memcmp(&*existing, &expected, sizeof(expected)))
            break;
        [[fallthrough]];
    case DELETE_RULE_COMMAND:
        if (existing != list.end()) {
            list.erase(existing);
            fixture.ownedAutomaticRules.remove(command.id_rule);
        }
        break;
    }
}
}

NetlinkFixture::NetlinkFixture(SocketFailure failure) : socketFailure(failure) {
    Q_ASSERT(active == nullptr);
    active = this;
    link.reset(new NetLinkManager());
}

NetlinkFixture::~NetlinkFixture() {
    link.reset();
    active = nullptr;
}

QList<SentNetlinkCommand> NetlinkFixture::sentCommands() const {
    std::lock_guard guard(sentMutex);
    return sent;
}

void NetlinkFixture::clearSentCommands() {
    std::lock_guard guard(sentMutex);
    sent.clear();
}

int NetlinkFixture::recordSentCommand(SentNetlinkCommand command) {
    std::lock_guard guard(sentMutex);
    sent.append(std::move(command));
    return sent.size();
}

extern "C" {
int __real_socket(int, int, int);
int __real_bind(int, const sockaddr *, socklen_t);
int __real_getsockname(int, sockaddr *, socklen_t *);
ssize_t __real_sendmsg(int, const msghdr *, int);
ssize_t __real_recvmsg(int, msghdr *, int);
int __real_close(int);
int __real_setsockopt(int, int, int, const void *, socklen_t);

int __wrap_setsockopt(int fd, int level, int name, const void *value, socklen_t length) {
    if (active && fd == fixtureSocket) {
        using Failure = NetlinkFixture::SocketFailure;
        if ((name == SO_RCVTIMEO && active->socketFailure == Failure::ReceiveTimeout) ||
            (name == SO_SNDTIMEO && active->socketFailure == Failure::SendTimeout)) {
            errno = ENOPROTOOPT;
            return -1;
        }
        return 0;
    }
    return __real_setsockopt(fd, level, name, value, length);
}

int __wrap_socket(int domain, int type, int protocol) {
    if (active && domain == AF_NETLINK && protocol == NETLINK_GENERIC)
        return fixtureSocket;
    return __real_socket(domain, type, protocol);
}

int __wrap_bind(int fd, const sockaddr *address, socklen_t length) {
    if (active && fd == fixtureSocket) {
        if (active->socketFailure == NetlinkFixture::SocketFailure::Bind) {
            errno = EADDRINUSE;
            return -1;
        }
        return 0;
    }
    return __real_bind(fd, address, length);
}

int __wrap_getsockname(int fd, sockaddr *address, socklen_t *length) {
    if (active && fd == fixtureSocket) {
        auto *local = reinterpret_cast<sockaddr_nl *>(address);
        *local = {};
        local->nl_family = AF_NETLINK;
        local->nl_pid = fixtureSocket;
        *length = sizeof(*local);
        return 0;
    }
    return __real_getsockname(fd, address, length);
}

ssize_t __wrap_sendmsg(int fd, const msghdr *message, int flags) {
    if (!active || fd != fixtureSocket)
        return __real_sendmsg(fd, message, flags);

    if (active->failSend) {
        errno = ECONNREFUSED;
        return -1;
    }

    const auto *header = static_cast<const nlmsghdr *>(message->msg_iov[0].iov_base);
    const auto *generic = static_cast<const genlmsghdr *>(NLMSG_DATA(header));
    const auto *attr = reinterpret_cast<const nlattr *>(reinterpret_cast<const char *>(generic) + GENL_HDRLEN);
    const auto *payload = reinterpret_cast<const char *>(attr) + NLA_HDRLEN;
    active->sequence = header->nlmsg_seq;
    active->discovering = header->nlmsg_type == GENL_ID_CTRL;

    if (active->discovering && generic->cmd == CTRL_CMD_GETFAMILY &&
        attr->nla_type == CTRL_ATTR_FAMILY_NAME && attr->nla_len == NLA_HDRLEN + sizeof(ADS_GENL_NAME) &&
        std::memcmp(payload, ADS_GENL_NAME, sizeof(ADS_GENL_NAME)) == 0) {
        ++active->discoveries;
        return message->msg_iov[0].iov_len;
    }

    const auto commandEnd = NLMSG_HDRLEN + GENL_HDRLEN + NLA_ALIGN(attr->nla_len);
    if (header->nlmsg_type != fixtureFamily || generic->cmd != ADS_GENL_REQUEST ||
        generic->version != ADS_GENL_VERSION || attr->nla_type != ADS_GENL_ATTR_COMMAND ||
        attr->nla_len != NLA_HDRLEN + sizeof(Command) ||
        header->nlmsg_len < commandEnd ||
        message->msg_iov[0].iov_len != header->nlmsg_len) {
        errno = EINVAL;
        return -1;
    }
    Command command{};
    std::memcpy(&command, payload, sizeof(command));
    QList<DynamicRuleFromKernel> replacement;
    QByteArray replacementPayload;
    if (command.action == REPLACE_SAVED_RULES_COMMAND) {
        if (header->nlmsg_len < commandEnd + NLA_HDRLEN) {
            errno = EINVAL;
            return -1;
        }
        const auto *extra = reinterpret_cast<const nlattr *>(reinterpret_cast<const char *>(header) + commandEnd);
        const auto bytes = extra->nla_len - NLA_HDRLEN;
        if (extra->nla_type != ADS_GENL_ATTR_RULES || bytes < 0 ||
            bytes % sizeof(DynamicRuleFromKernel) ||
            header->nlmsg_len != commandEnd + NLA_ALIGN(extra->nla_len)) {
            errno = EINVAL;
            return -1;
        }
        replacementPayload = QByteArray(reinterpret_cast<const char *>(extra) + NLA_HDRLEN, bytes);
        for (int offset = 0; offset < bytes; offset += sizeof(DynamicRuleFromKernel)) {
            DynamicRuleFromKernel rule{};
            std::memcpy(&rule, reinterpret_cast<const char *>(extra) + NLA_HDRLEN + offset, sizeof(rule));
            replacement.append(rule);
        }
    } else if (header->nlmsg_len != commandEnd) {
        errno = EINVAL;
        return -1;
    }
    active->request = command;
    SentNetlinkCommand snapshot{};
    snapshot.action = command.action;
    snapshot.ruleId = command.id_rule;
    snapshot.direction = command.in_out;
    snapshot.sourcePort = command.port_src;
    snapshot.destinationPort = command.port_dest;
    snapshot.protocol = command.proto;
    snapshot.verdict = command.verdict;
    snapshot.addressFlags = command.address_flags;
    if (changesRule(command.action) && command.action != DELETE_RULE_COMMAND) {
        if (!(command.address_flags & ADS_RULE_ANY_SOURCE))
            snapshot.source = QHostAddress(command.src_ip).toString();
        if (!(command.address_flags & ADS_RULE_ANY_DESTINATION))
            snapshot.destination = QHostAddress(command.dest_ip).toString();
    }
    snapshot.wireLength = header->nlmsg_len;
    snapshot.listOffset = command.list_offset;
    snapshot.replacementPayload = std::move(replacementPayload);
    const auto sentCount = active->recordSentCommand(snapshot);
    if (active->familyError)
        return message->msg_iov[0].iov_len;
    active->refused = !active->acknowledgement || sentCount == active->refuseRequest;
    if (command.action == REPLACE_SAVED_RULES_COMMAND && active->observeReplacement)
        active->observeReplacement();
    if (command.action == GET_SAVED_RULES_COMMAND && active->observeSavedRead)
        active->observeSavedRead();
    if (!active->refused) {
        if (command.action == REPLACE_SAVED_RULES_COMMAND && !active->discardReplacement) {
            active->savedRules = replacement;
            active->firewall.policy_ready = true;
            active->firewall.owner_port = active->claimedPort;
            ++active->listGeneration;
        } else if (command.action == ENABLE_PROTECTION_COMMAND) {
            if (active->firewall.policy_ready)
                active->firewall.enabled = active->firewall.configured = 1;
            else
                active->refused = true;
        } else if (command.action == PAUSE_COMMAND || command.action == START_COMMAND) {
            active->firewall.enabled = command.action == START_COMMAND;
        } else if (command.action == CLEAR_AUTOMATIC_RULES_COMMAND) {
            for (int i = active->dynamicRules.size() - 1; i >= 0; --i)
                if (active->ownedAutomaticRules.contains(active->dynamicRules.at(i).id_rule))
                    active->dynamicRules.removeAt(i);
            active->ownedAutomaticRules.clear();
        } else if (active->trackRules && changesRule(command.action)) {
            applyRule(*active, command);
        }
    }
    return message->msg_iov[0].iov_len;
}

ssize_t __wrap_recvmsg(int fd, msghdr *message, int flags) {
    if (!active || fd != fixtureSocket)
        return __real_recvmsg(fd, message, flags);

    auto *header = static_cast<nlmsghdr *>(message->msg_iov[0].iov_base);
    auto *generic = static_cast<genlmsghdr *>(NLMSG_DATA(header));
    auto *attr = reinterpret_cast<nlattr *>(reinterpret_cast<char *>(generic) + GENL_HDRLEN);
    auto *sender = static_cast<sockaddr_nl *>(message->msg_name);
    sender->nl_family = AF_NETLINK;
    sender->nl_pid = 0;
    message->msg_namelen = sizeof(*sender);

    const auto &command = active->request;
    const auto &rules = ruleList(*active, command);
    void *payload = reinterpret_cast<char *>(attr) + NLA_HDRLEN;
    size_t size;
    if (active->discovering) {
        size = sizeof(fixtureFamily);
        std::memcpy(payload, &fixtureFamily, size);
    } else if (active->familyError) {
        nlmsgerr error{};
        error.error = -std::exchange(active->familyError, 0);
        std::memcpy(generic, &error, sizeof(error));
        header->nlmsg_len = NLMSG_LENGTH(sizeof(error));
        header->nlmsg_type = NLMSG_ERROR;
        header->nlmsg_seq = active->sequence;
        return header->nlmsg_len;
    } else if (command.action == GET_FIREWALL_STATE_COMMAND) {
        if (std::exchange(active->waitForFirewallReply, false)) {
            active->awaitingReply.release();
            active->continueReply.tryAcquire(1, 2000);
        }
        size = sizeof(active->firewall);
        std::memcpy(payload, &active->firewall, size);
    } else if (command.action == GET_RULE_COMMAND) {
        if (active->lookupUnreachable) {
            errno = EAGAIN;
            return -1;
        }
        AdsRuleLookup lookup{};
        for (const auto &rule : rules) {
            if (rule.id_rule == command.id_rule) {
                lookup = {1, rule};
                break;
            }
        }
        size = sizeof(lookup);
        std::memcpy(payload, &lookup, size);
    } else if (command.action == GET_DYNAMIC_RULES_COMMAND || command.action == GET_SAVED_RULES_COMMAND) {
        const auto fault = command.list_offset ? active->pageFault : NetlinkFixture::PageFault::None;
        if (fault == NetlinkFixture::PageFault::Missing ||
            (command.action == GET_SAVED_RULES_COMMAND && active->savedListUnreachable) ||
            (command.action == GET_DYNAMIC_RULES_COMMAND && active->dynamicListUnreachable)) {
            errno = EAGAIN;
            return -1;
        }
        AdsRulePage page{};
        if (command.list_offset && (active->invalidatePageOnce || active->invalidateEveryPage)) {
            active->invalidatePageOnce = false;
            ++active->listGeneration;
        } else {
            page.generation = active->listGeneration;
            for (size_t i = command.list_offset; i < size_t(rules.size()); ++i) {
                if (page.count == ADS_RULES_PER_PAGE) {
                    page.next_offset = i;
                    break;
                }
                page.rules[page.count++] = {rules.at(i), active->packetsMatched.value(rules.at(i).id_rule), 0};
            }
        }
        size = offsetof(AdsRulePage, rules) + page.count * sizeof(page.rules[0]);
        switch (fault) {
        case NetlinkFixture::PageFault::Truncated: --size; break;
        case NetlinkFixture::PageFault::WrongGeneration: ++page.generation; break;
        case NetlinkFixture::PageFault::InvalidCount: page.count = ADS_RULES_PER_PAGE + 1; break;
        case NetlinkFixture::PageFault::RepeatedOffset: page.next_offset = command.list_offset; break;
        default: break;
        }
        std::memcpy(payload, &page, size);
    } else {
        if ((command.action == ADD_RULE_COMMAND && active->waitForRuleReply) ||
            (command.action == REPLACE_SAVED_RULES_COMMAND && active->waitForReplacementReply)) {
            active->awaitingReply.release();
            active->continueReply.tryAcquire(1, 2000);
        }
        if (command.action == DELETE_MATCHING_RULE_COMMAND && active->waitForRuleDeletionReply) {
            active->waitForRuleDeletionReply = false;
            active->awaitingReply.release();
            active->continueReply.tryAcquire(1, 2000);
        }
        if (active->lostReplies > 0) {
            --active->lostReplies;
            errno = EAGAIN;
            return -1;
        }
        const quint8 ack = !active->refused;
        size = sizeof(ack);
        std::memcpy(payload, &ack, size);
    }
    attr->nla_len = NLA_HDRLEN + size;
    attr->nla_type = active->discovering ? CTRL_ATTR_FAMILY_ID : ADS_GENL_ATTR_REPLY;
    generic->cmd = active->discovering ? CTRL_CMD_NEWFAMILY : ADS_GENL_REQUEST;
    generic->version = active->discovering ? 2 : ADS_GENL_VERSION;
    header->nlmsg_len = NLMSG_HDRLEN + GENL_HDRLEN + NLA_ALIGN(attr->nla_len);
    header->nlmsg_seq = active->sequence - (!active->discovering && active->staleReply ? 1 : 0);
    header->nlmsg_type = active->discovering ? GENL_ID_CTRL : fixtureFamily;
    return header->nlmsg_len;
}

int __wrap_close(int fd) {
    if (active && fd == fixtureSocket) {
        active->closed = true;
        return 0;
    }
    return __real_close(fd);
}
}
