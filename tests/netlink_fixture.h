#ifndef TESTS_NETLINK_FIXTURE_H
#define TESTS_NETLINK_FIXTURE_H

#include "Common/netlinkmanager.h"

#include <QSemaphore>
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
    unsigned int addressFlags;
    unsigned int listOffset;
};

class NetlinkFixture {
public:
    enum class PageFault { None, Missing, Truncated, WrongGeneration, InvalidCount, RepeatedOffset };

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
    bool trackRules = false;
    bool lookupUnreachable = false;
    bool invalidatePageOnce = false;
    PageFault pageFault = PageFault::None;
    unsigned int listGeneration = 1;
    bool waitForRuleReply = false;
    QSemaphore awaitingReply, continueReply;
    unsigned int sequence = 0;
    Command request{};
    bool discovering = false;
    bool refused = false;

private:
    std::unique_ptr<NetLinkManager> link;
};

#endif
