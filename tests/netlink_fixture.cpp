#include "netlink_fixture.h"

#include <algorithm>
#include <cstring>
#include <cerrno>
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
    switch (command.action) {
    case ADD_RULE_COMMAND:
        if (existing == list.end())
            list.append(expected);
        else if (std::memcmp(&*existing, &expected, sizeof(expected)))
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
        if (existing != list.end())
            list.erase(existing);
        break;
    }
}
}

NetlinkFixture::NetlinkFixture() {
    Q_ASSERT(active == nullptr);
    active = this;
    link.reset(new NetLinkManager());
}

NetlinkFixture::~NetlinkFixture() {
    link.reset();
    active = nullptr;
}

extern "C" {
int __real_socket(int, int, int);
int __real_bind(int, const sockaddr *, socklen_t);
ssize_t __real_sendmsg(int, const msghdr *, int);
ssize_t __real_recvmsg(int, msghdr *, int);
int __real_close(int);
int __real_setsockopt(int, int, int, const void *, socklen_t);

int __wrap_setsockopt(int fd, int level, int name, const void *value, socklen_t length) {
    if (active && fd == fixtureSocket)
        return 0;
    return __real_setsockopt(fd, level, name, value, length);
}

int __wrap_socket(int domain, int type, int protocol) {
    if (active && domain == AF_NETLINK && protocol == NETLINK_GENERIC)
        return fixtureSocket;
    return __real_socket(domain, type, protocol);
}

int __wrap_bind(int fd, const sockaddr *address, socklen_t length) {
    if (active && fd == fixtureSocket)
        return 0;
    return __real_bind(fd, address, length);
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
        std::memcmp(payload, ADS_GENL_NAME, sizeof(ADS_GENL_NAME)) == 0)
        return message->msg_iov[0].iov_len;

    if (header->nlmsg_type != fixtureFamily || generic->cmd != ADS_GENL_REQUEST ||
        generic->version != ADS_GENL_VERSION || attr->nla_type != ADS_GENL_ATTR_COMMAND ||
        attr->nla_len != NLA_HDRLEN + sizeof(Command) ||
        header->nlmsg_len != NLMSG_HDRLEN + GENL_HDRLEN + NLA_ALIGN(attr->nla_len) ||
        message->msg_iov[0].iov_len != header->nlmsg_len) {
        errno = EINVAL;
        return -1;
    }
    Command command{};
    std::memcpy(&command, payload, sizeof(command));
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
    active->sent.append(snapshot);
    active->refused = !active->acknowledgement || active->sent.size() == active->refuseRequest;
    if (active->trackRules && changesRule(command.action) && !active->refused)
        applyRule(*active, command);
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
        if (fault == NetlinkFixture::PageFault::Missing) {
            errno = EAGAIN;
            return -1;
        }
        AdsRulePage page{};
        if (command.list_offset && active->invalidatePageOnce) {
            active->invalidatePageOnce = false;
            ++active->listGeneration;
        } else {
            page.generation = active->listGeneration;
            for (size_t i = command.list_offset; i < size_t(rules.size()); ++i) {
                if (page.count == ADS_RULES_PER_PAGE) {
                    page.next_offset = i;
                    break;
                }
                page.rules[page.count++] = rules.at(i);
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
        if (command.action == ADD_RULE_COMMAND && active->waitForRuleReply) {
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
