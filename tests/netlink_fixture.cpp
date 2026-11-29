#include "netlink_fixture.h"

#include <cstring>
#include <new>

namespace {
constexpr int fixtureSocket = 431;
NetlinkFixture *active = nullptr;
}

NetlinkFixture::NetlinkFixture() {
    Q_ASSERT(active == nullptr);
    active = this;
    link = new (storage) NetLinkManager(NETLINK_USERSOCK);
}

NetlinkFixture::~NetlinkFixture() {
    if (!closed)
        link->closeNetlinkSocket();
    active = nullptr;
}

extern "C" {
int __real_socket(int, int, int);
int __real_bind(int, const sockaddr *, socklen_t);
ssize_t __real_sendmsg(int, const msghdr *, int);
ssize_t __real_recvmsg(int, msghdr *, int);
int __real_close(int);

int __wrap_socket(int domain, int type, int protocol) {
    if (active && domain == AF_NETLINK && protocol == NETLINK_USERSOCK)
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

    auto *header = static_cast<nlmsghdr *>(message->msg_iov[0].iov_base);
    Command command;
    std::memcpy(&command, NLMSG_DATA(header), sizeof(command));
    SentNetlinkCommand snapshot{};
    snapshot.action = command.action;
    if (command.action == ADD_RULE_COMMAND || command.action == DELETE_RULE_COMMAND
        || command.action == UPDATE_RULE_COMMAND) {
        const RuleToKernel &rule = *command.rule;
        snapshot.ruleId = rule.id_rule;
        snapshot.direction = rule.in_out;
        snapshot.sourcePort = rule.port_src;
        snapshot.destinationPort = rule.port_dest;
        snapshot.protocol = rule.proto;
        snapshot.verdict = rule.action;
        if (command.action == ADD_RULE_COMMAND) {
            snapshot.source = QString::fromUtf8(rule.ip_src);
            snapshot.destination = QString::fromUtf8(rule.ip_dest);
        }
    }
    active->sent.append(snapshot);
    active->replyIndex = 0;
    return message->msg_iov[0].iov_len;
}

ssize_t __wrap_recvmsg(int fd, msghdr *message, int flags) {
    if (!active || fd != fixtureSocket)
        return __real_recvmsg(fd, message, flags);

    auto *header = static_cast<nlmsghdr *>(message->msg_iov[0].iov_base);
    void *payload = NLMSG_DATA(header);
    if (active->sent.last().action != GET_DYNAMIC_RULES_COMMAND) {
        std::memcpy(payload, &active->acknowledgement, sizeof(bool));
    } else if (active->replyIndex++ == 0) {
        const int count = active->dynamicRules.size();
        std::memcpy(payload, &count, sizeof(count));
    } else {
        const auto &rule = active->dynamicRules.at(active->replyIndex - 2);
        std::memcpy(payload, &rule, sizeof(rule));
    }
    return message->msg_iov[0].iov_len;
}

int __wrap_close(int fd) {
    if (active && fd == fixtureSocket) {
        active->closed = true;
        return 0;
    }
    return __real_close(fd);
}
}
