#include "netlink_fixture.h"

#include <cstring>
#include <cerrno>
#include <QHostAddress>

namespace {
constexpr int fixtureSocket = 431;
NetlinkFixture *active = nullptr;
}

NetlinkFixture::NetlinkFixture() {
    Q_ASSERT(active == nullptr);
    active = this;
    link.reset(new NetLinkManager(NETLINK_USERSOCK));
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

    if (active->failSend) {
        errno = ECONNREFUSED;
        return -1;
    }

    const auto *header = static_cast<const nlmsghdr *>(message->msg_iov[0].iov_base);
    if (message->msg_iov[0].iov_len != NLMSG_LENGTH(sizeof(Command)) ||
        header->nlmsg_len != NLMSG_LENGTH(sizeof(Command))) {
        errno = EINVAL;
        return -1;
    }
    Command command{};
    std::memcpy(&command, NLMSG_DATA(header), sizeof(command));
    SentNetlinkCommand snapshot{};
    snapshot.action = command.action;
    snapshot.ruleId = command.id_rule;
    snapshot.direction = command.in_out;
    snapshot.sourcePort = command.port_src;
    snapshot.destinationPort = command.port_dest;
    snapshot.protocol = command.proto;
    snapshot.verdict = command.verdict;
    snapshot.source = command.src_ip ? QHostAddress(command.src_ip).toString() : QString();
    snapshot.destination = command.dest_ip ? QHostAddress(command.dest_ip).toString() : QString();
    snapshot.wireLength = header->nlmsg_len;
    active->sequence = header->nlmsg_seq;
    active->sent.append(snapshot);
    active->replyIndex = 0;
    return message->msg_iov[0].iov_len;
}

ssize_t __wrap_recvmsg(int fd, msghdr *message, int flags) {
    if (!active || fd != fixtureSocket)
        return __real_recvmsg(fd, message, flags);

    auto *header = static_cast<nlmsghdr *>(message->msg_iov[0].iov_base);
    auto *sender = static_cast<sockaddr_nl *>(message->msg_name);
    sender->nl_family = AF_NETLINK;
    sender->nl_pid = 0;
    message->msg_namelen = sizeof(*sender);

    void *payload = NLMSG_DATA(header);
    size_t size;
    const int action = active->sent.last().action;
    const auto &rules = action == GET_DYNAMIC_RULES_COMMAND ? active->dynamicRules : active->savedRules;
    if (action != GET_DYNAMIC_RULES_COMMAND && action != GET_SAVED_RULES_COMMAND) {
        if (active->lostReplies > 0) {
            --active->lostReplies;
            errno = EAGAIN;
            return -1;
        }
        const quint8 ack = active->acknowledgement && active->sent.size() != active->refuseRequest;
        size = sizeof(ack);
        std::memcpy(payload, &ack, size);
    } else if (active->replyIndex++ == 0) {
        const int count = rules.size();
        size = sizeof(count);
        std::memcpy(payload, &count, size);
    } else {
        const auto &rule = rules.at(active->replyIndex - 2);
        size = sizeof(rule);
        std::memcpy(payload, &rule, size);
    }
    header->nlmsg_len = NLMSG_LENGTH(size);
    header->nlmsg_seq = active->sequence - (active->staleReply ? 1 : 0);
    header->nlmsg_type = NLMSG_DONE;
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
