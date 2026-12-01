#ifndef TESTS_NETLINK_FIXTURE_H
#define TESTS_NETLINK_FIXTURE_H

#include "Common/netlinkmanager.h"

#include <memory>

struct SentNetlinkCommand {
    int action;
    int ruleId;
    unsigned int direction;
    QString source;
    QString destination;
    int sourcePort;
    int destinationPort;
    unsigned int protocol;
    unsigned int verdict;
    unsigned int wireLength;
};

class NetlinkFixture {
public:
    NetlinkFixture();
    ~NetlinkFixture();

    NetlinkFixture(const NetlinkFixture &) = delete;
    NetlinkFixture &operator=(const NetlinkFixture &) = delete;

    NetLinkManager &manager() { return *link; }
    QList<SentNetlinkCommand> sent;
    QList<DynamicRuleFromKernel> dynamicRules, savedRules;
    bool acknowledgement = true;
    int refuseRequest = 0;
    int lostReplies = 0;
    bool closed = false;
    bool failSend = false;
    bool staleReply = false;
    unsigned int sequence = 0;
    int replyIndex = 0;

private:
    std::unique_ptr<NetLinkManager> link;
};

#endif
