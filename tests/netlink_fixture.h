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
};

class NetlinkFixture {
public:
    NetlinkFixture();
    ~NetlinkFixture();

    NetlinkFixture(const NetlinkFixture &) = delete;
    NetlinkFixture &operator=(const NetlinkFixture &) = delete;

    NetLinkManager &manager() { return *link; }
    QList<SentNetlinkCommand> sent;
    QList<DynamicRuleFromKernel> dynamicRules;
    bool acknowledgement = true;
    bool closed = false;
    int replyIndex = 0;

private:
    // The legacy destructor deletes both an allocation and a pointer into it.
    alignas(NetLinkManager) unsigned char storage[sizeof(NetLinkManager)]{};
    NetLinkManager *link;
};

#endif
