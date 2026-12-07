#ifndef TESTS_NETLINK_FIXTURE_H
#define TESTS_NETLINK_FIXTURE_H

#include "Policy/adapters/netlink/netlinkmanager.h"

#include <QSemaphore>
#include <QHash>
#include <QSet>
#include <functional>
#include <memory>
#include <mutex>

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
    QByteArray replacementPayload;
};

class NetlinkFixture {
public:
    enum class PageFault { None, Missing, Truncated, WrongGeneration, InvalidCount, RepeatedOffset };
    enum class SocketFailure { None, Bind, ReceiveTimeout, SendTimeout };

    explicit NetlinkFixture(SocketFailure failure = SocketFailure::None);
    ~NetlinkFixture();

    NetlinkFixture(const NetlinkFixture &) = delete;
    NetlinkFixture &operator=(const NetlinkFixture &) = delete;

    NetLinkManager &manager() { return *link; }
    std::unique_ptr<NetLinkManager> takeManager() { return std::move(link); }
    QList<SentNetlinkCommand> sentCommands() const;
    void clearSentCommands();
    int recordSentCommand(SentNetlinkCommand command);
    QList<DynamicRuleFromKernel> dynamicRules, savedRules;
    QSet<int> ownedAutomaticRules;
    QHash<int, unsigned> packetsMatched;
    bool acknowledgement = true;
    int refuseRequest = 0;
    int lostReplies = 0;
    bool closed = false;
    bool failSend = false;
    bool staleReply = false;
    bool trackRules = false;
    bool lookupUnreachable = false;
    bool savedListUnreachable = false;
    bool dynamicListUnreachable = false;
    bool discardReplacement = false;
    SocketFailure socketFailure;
    int familyError = 0;
    int discoveries = 0;
    AdsFirewallState firewall{1, 1, 0, 0, 1};
    unsigned int claimedPort = 431;
    bool invalidatePageOnce = false;
    bool invalidateEveryPage = false;
    PageFault pageFault = PageFault::None;
    unsigned int listGeneration = 1;
    bool waitForRuleReply = false;
    bool waitForRuleDeletionReply = false;
    bool waitForReplacementReply = false;
    bool waitForFirewallReply = false;
    std::function<void()> observeReplacement;
    std::function<void()> observeSavedRead;
    QSemaphore awaitingReply, continueReply;
    unsigned int sequence = 0;
    Command request{};
    bool discovering = false;
    bool refused = false;

private:
    std::unique_ptr<NetLinkManager> link;
    mutable std::mutex sentMutex;
    QList<SentNetlinkCommand> sent;
};

#endif
