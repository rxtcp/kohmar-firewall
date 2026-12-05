#include "Common/ConnectionTree.h"
#include "Common/adressresolver.h"
#include "Common/packet_ring.h"
#include "Common/utils/Pool.h"

#include "Common/utils/ConfigReader.h"
#include "Common/utils/NullLogger.h"
#include "Common/utils/PlatformFactory.h"
#include "Common/utils/PrintfLogger.h"
#include "Common/utils/SocketSignal.h"
#include "Common/utils/StdThread.h"
#include "Common/utils/SyslogLogger.h"
#include "Common/utils/UnixLowLevelSocket.h"
#include "temporary_files.h"

#include <QtTest>
#include <arpa/inet.h>
#include <netdb.h>
#include <array>
#include <cstdarg>
#include <cstring>
#include <fcntl.h>
#include <memory>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <system_error>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <utility>
#include <iostream>
#include <atomic>
#include <unistd.h>

static_assert(!std::is_copy_constructible_v<ConnectionTree>);
static_assert(!std::is_copy_assignable_v<ConnectionTree>);

namespace {
int boundPort = 0;
bool skipConnectRetryDelay = false;
std::string loggedMessage;
std::string loggedIdentity;
const char *activeLogIdentity = nullptr;
thread_local bool refuseNextThread = false;
QSemaphore releaseSlowLookup, slowLookupReturned;

QString signalPath(const std::string &name) {
    return QString("/tmp/kohmar-signals-%1/%2").arg(geteuid()).arg(QString::fromStdString(name));
}
}

extern "C" {
int __real_bind(int, const sockaddr *, socklen_t);
unsigned __real_sleep(unsigned);
hostent *__real_gethostbyname(const char *);
int __real_getaddrinfo(const char *, const char *, const addrinfo *, addrinfo **);
int __real_pthread_create(pthread_t *, const pthread_attr_t *, void *(*)(void *), void *);

void __wrap_syslog(int, const char *format, ...) {
    char text[256];
    va_list arguments;
    va_start(arguments, format);
    std::vsnprintf(text, sizeof(text), format, arguments);
    va_end(arguments);
    loggedMessage = text;
    loggedIdentity = activeLogIdentity ? activeLogIdentity : "";
}

void __wrap_openlog(const char *identity, int, int) { activeLogIdentity = identity; }
void __wrap_closelog() { activeLogIdentity = nullptr; }

int __wrap_bind(int fd, const sockaddr *address, socklen_t size) {
    const int result = __real_bind(fd, address, size);
    if (result == 0 && address->sa_family == AF_INET) {
        sockaddr_in local{};
        socklen_t length = sizeof(local);
        if (getsockname(fd, reinterpret_cast<sockaddr *>(&local), &length) == 0)
            boundPort = ntohs(local.sin_port);
    }
    return result;
}

unsigned __wrap_sleep(unsigned seconds) {
    return skipConnectRetryDelay ? 0 : __real_sleep(seconds);
}

hostent *__wrap_gethostbyname(const char *name) {
    if (std::strcmp(name, "missing.test") == 0)
        return nullptr;
    return __real_gethostbyname(name);
}

int __wrap_getaddrinfo(const char *name, const char *service, const addrinfo *hints, addrinfo **result) {
    if (std::strcmp(name, "absent.test") == 0 || std::strcmp(name, "missing.test") == 0)
        return EAI_NONAME;
    if (std::strcmp(name, "dns-unavailable.test") == 0)
        return EAI_AGAIN;
    if (std::strcmp(name, "slow.test") == 0) {
        releaseSlowLookup.tryAcquire(1, 3000);
        slowLookupReturned.release();
        return EAI_NONAME;
    }
    return __real_getaddrinfo(name, service, hints, result);
}

int __wrap_pthread_create(pthread_t *thread, const pthread_attr_t *attributes,
                          void *(*entry)(void *), void *argument) {
    if (std::exchange(refuseNextThread, false))
        return EAGAIN;
    return __real_pthread_create(thread, attributes, entry, argument);
}
}

class CommonTest : public QObject {
    Q_OBJECT

private slots:
    void slowResolverReturnsATemporaryFailureWithinTheLookupDeadline() {
        QElapsedTimer timer;
        timer.start();
        const auto result = AdressResolver::resolve("slow.test");
        const auto elapsed = timer.elapsed();
        releaseSlowLookup.release();
        QVERIFY(slowLookupReturned.tryAcquire(1, 1000));
        QVERIFY(!result.has_value());
        QVERIFY2(elapsed < 2500, qPrintable(QString("DNS took %1 ms").arg(elapsed)));
    }

    void initTestCase() {
        // Keep standard input available throughout the socket fixtures.
        if (fcntl(STDIN_FILENO, F_GETFD) == -1) {
            input = open("/dev/null", O_RDONLY);
            QCOMPARE(input, STDIN_FILENO);
        }
    }

    void cleanupTestCase() {
        if (input >= 0)
            close(input);
    }

    void configTrimsValuesAndSectionOverridesGlobals() {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const QString path = directory.filePath("reader.conf");
        QVERIFY(writeFile(path, "  # comment\r\n amount = 42 \r\n"
                                "invalid=nope\niface=eth0\n"
                                "<device capture>\niface=lo\nname=test\n</device>\n"
                                "iface=wlan0\n"));
        ConfigReader config(path.toStdString(), false);
        QVERIFY(config.isOk());
        QCOMPARE(config.getGlobalProperty("amount", -1), 42);
        QCOMPARE(config.getGlobalProperty("invalid", -1), -1);
        QCOMPARE(config.getGlobalProperty("unset", 7), 7);
        QCOMPARE(config.getGlobalProperty("iface", std::string()), std::string("wlan0"));
        QCOMPARE(config.getProperty("capture", "iface"), std::string("lo"));
        QCOMPARE(config.getProperty("missing", "iface"), std::string());
        QCOMPARE(config.getProperty("capture", "unset"), std::string());

        std::vector<std::string> sections{"previous"};
        config.getNames(sections);
        QVERIFY(sections == std::vector<std::string>{"capture"});
        std::map<std::string, std::string> properties;
        config.getAllGlobalProperties(properties);
        QCOMPARE(properties.size(), size_t(3));
        config.getPropertiesForSection("capture", properties);
        QCOMPARE(properties.size(), size_t(2));
        config.getAllPropertiesForSectionWithGlobal("capture", properties);
        QCOMPARE(properties.size(), size_t(4));
        QCOMPARE(properties.at("iface"), std::string("lo"));
        QCOMPARE(properties.at("name"), std::string("test"));

        QVERIFY(writeFile(path, "iface=lo\n"));
        QVERIFY(config.readConfig(false));
        QCOMPARE(config.getGlobalProperty("iface", std::string()), std::string("lo"));
        QCOMPARE(config.getGlobalProperty("amount", -1), -1);
    }

    void malformedConfigIsRejectedAndAValidReloadReplacesIt() {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto path = directory.filePath("reader.conf");
        QVERIFY(writeFile(path, "iface\nlogging=off\n"));
        ConfigReader config(path.toStdString(), false);
        QVERIFY(!config.isOk());
        QCOMPARE(config.getGlobalProperty("logging", std::string("missing")), std::string("missing"));

        QVERIFY(writeFile(path, "logging=off\nsize=20bytes\n"));
        QVERIFY(config.readConfig(false));
        QVERIFY(config.isOk());
        QCOMPARE(config.getGlobalProperty("logging", std::string("missing")), std::string("off"));
        QCOMPARE(config.getGlobalProperty("size", 40), 40);
    }

    void invalidReloadDoesNotPublishAPartiallyReadConfiguration_data() {
        QTest::addColumn<QByteArray>("invalid");
        QTest::newRow("missing-equals") << QByteArray("amount\n");
        QTest::newRow("empty-key") << QByteArray("=2\n");
        QTest::newRow("unterminated-section") << QByteArray("<device capture\n");
        QTest::newRow("missing-name") << QByteArray("<device>\n");
        QTest::newRow("extra-section-field") << QByteArray("<device capture extra>\n</device>\n");
        QTest::newRow("reserved-section-name") << QByteArray("<device _global>\n</device>\n");
        QTest::newRow("unexpected-close") << QByteArray("</device>\n");
        QTest::newRow("wrong-close") << QByteArray("<device capture>\n</reader>\n");
        QTest::newRow("nested-section") << QByteArray("<device capture>\n<reader tcp>\n");
        QTest::newRow("unclosed-section") << QByteArray("<device capture>\namount=10\n");
    }

    void invalidReloadDoesNotPublishAPartiallyReadConfiguration() {
        QFETCH(QByteArray, invalid);
        QTemporaryDir directory;
        const auto path = directory.filePath("reader.conf");
        QVERIFY(writeFile(path, "amount=12\n"));
        ConfigReader config(path.toStdString(), false);
        QVERIFY(config.isOk());
        QVERIFY(writeFile(path, "amount=42\n" + invalid + "other=55\n"));
        QVERIFY(!config.readConfig(false));
        QVERIFY(!config.isOk());
        QCOMPARE(config.getGlobalProperty("amount", 0), 12);
        QCOMPARE(config.getGlobalProperty("other", 0), 0);

        QVERIFY(writeFile(path, "other = +55 # count\nhex=0xff\ninvalid=+-2\noverflow=2147483648\n"));
        QVERIFY(config.readConfig(false));
        QVERIFY(config.isOk());
        QCOMPARE(config.getGlobalProperty("amount", 0), 0);
        QCOMPARE(config.getGlobalProperty("other", 0), 55);
        QCOMPARE(config.getGlobalProperty("hex", 1), 1);
        QCOMPARE(config.getGlobalProperty("invalid", 1), 1);
        QCOMPARE(config.getGlobalProperty("overflow", 1), 1);
    }

    void resolverDistinguishesNoAddressFromTemporaryFailure() {
        const auto successful = AdressResolver::resolve("192.0.2.91");
        QVERIFY(successful.has_value());
        QCOMPARE(*successful, QList<QHostAddress>{QHostAddress("192.0.2.91")});
        const auto empty = AdressResolver::resolve("absent.test");
        QVERIFY(empty.has_value());
        QVERIFY(empty->isEmpty());
        const auto temporary = AdressResolver::resolve("dns-unavailable.test");
        QVERIFY(!temporary.has_value());
    }

    void kernelRingMetadataDeterminesTheMappingSize_data() {
        QTest::addColumn<unsigned>("version");
        QTest::addColumn<unsigned>("bytes");
        QTest::addColumn<int>("replyLength");
        QTest::addColumn<size_t>("expected");
        QTest::newRow("4-kib-pages") << unsigned(ADS_RING_VERSION) << 8192u << 8 << size_t(8192);
        QTest::newRow("64-kib-pages") << unsigned(ADS_RING_VERSION) << 65536u << 8 << size_t(65536);
        QTest::newRow("old-layout") << unsigned(ADS_RING_VERSION - 1) << 8192u << 8 << size_t(0);
        QTest::newRow("truncated-reply") << unsigned(ADS_RING_VERSION) << 8192u << 4 << size_t(0);
        QTest::newRow("missing-data-slot") << unsigned(ADS_RING_VERSION) << 2048u << 8 << size_t(0);
        QTest::newRow("unaligned-size") << unsigned(ADS_RING_VERSION) << 8193u << 8 << size_t(0);
        QTest::newRow("over-maximum") << unsigned(ADS_RING_VERSION) << 0x80000000u << 8 << size_t(0);
    }

    void kernelRingMetadataDeterminesTheMappingSize() {
        QFETCH(unsigned, version);
        QFETCH(unsigned, bytes);
        QFETCH(int, replyLength);
        QFETCH(size_t, expected);
        QTemporaryFile layout;
        QVERIFY(layout.open());
        const AdsRingInfo info{version, bytes};
        QCOMPARE(layout.write(reinterpret_cast<const char *>(&info), replyLength), qint64(replyLength));
        QVERIFY(layout.flush());
        QVERIFY(layout.seek(0));
        const auto length = PacketRingReader::mappingSize(layout.handle());
        const auto error = errno;
        QCOMPARE(length, expected);
        if (!expected)
            QCOMPARE(error, EPROTO);
    }

    void ringLayoutReadRequiresAnOpenDevice() {
        QCOMPARE(PacketRingReader::mappingSize(-1), size_t(0));
        QCOMPARE(errno, EBADF);
    }

    void ringCountersPreserveTheHighWordAndReportSkippedSlots() {
        alignas(AdsRingControl) char memory[2 * ADS_FRAME_BYTES]{};
        const AdsRingControl control{1, ADS_RING_VERSION, {4, 1}, {2, 1}, 0};
        std::memcpy(memory, &control, sizeof(control));
        auto *frame = memory + ADS_FRAME_BYTES;
        const NewPacketHeader header{1, 1};
        std::memcpy(frame, &header, sizeof(header));
        frame[sizeof(header)] = 'A';
        const __u64 publication = (1ULL << 32) + 4;
        std::memcpy(frame + ADS_FRAME_SEQUENCE_OFFSET, &publication, sizeof(publication));
        PacketRingReader reader(memory, 2);
        QVERIFY(reader.compatible());
        const auto observed = reader.publication();
        QVERIFY(observed);
        QCOMPARE(observed->sequence, publication);
        QCOMPARE(observed->dropped, (1ULL << 32) + 2);

        std::atomic<bool> stop{false};
        QList<__u64> delivered;
        QByteArray payload;
        const auto receive = [&](const char *bytes, int size, AdsCaptureInfo, __u64 sequence) {
            delivered.append(sequence);
            payload.append(bytes, size);
        };
        QCOMPARE(reader.readAvailable(stop, receive), publication - 1);
        QCOMPARE(delivered, QList<__u64>{publication});
        QCOMPARE(payload, QByteArray("A"));
        QCOMPARE(reader.readAvailable(stop, receive), 0ULL);

        auto next = control;
        ++next.sequence.low;
        std::memcpy(memory, &next, sizeof(next));
        QCOMPARE(reader.readAvailable(stop, receive), 1ULL);
        QCOMPARE(delivered.size(), 1);

        // A producer can reuse a slot after the reader has loaded the cursor.
        // The observed slot belongs to the following publication in that case.
        ++next.sequence.low;
        std::memcpy(memory, &next, sizeof(next));
        const auto reused = publication + 3;
        std::memcpy(frame, &header, sizeof(header));
        std::memcpy(frame + ADS_FRAME_SEQUENCE_OFFSET, &reused, sizeof(reused));
        frame[sizeof(header)] = 'B';
        QCOMPARE(reader.readAvailable(stop, receive), 1ULL);
        QCOMPARE(delivered.size(), 1);
        ++next.sequence.low;
        std::memcpy(memory, &next, sizeof(next));
        stop = true;
        QCOMPARE(reader.readAvailable(stop, receive), 0ULL);
        QCOMPARE(delivered.size(), 1);
        stop = false;
        QCOMPARE(reader.readAvailable(stop, receive), 0ULL);
        QCOMPARE(delivered, (QList<__u64>{publication, reused}));
        QCOMPARE(payload, QByteArray("AB"));
        ++next.sequence.low;
        std::memcpy(memory, &next, sizeof(next));
        const auto emptySequence = reused + 1;
        const NewPacketHeader empty{1, 0};
        std::memcpy(frame, &empty, sizeof(empty));
        std::memcpy(frame + ADS_FRAME_SEQUENCE_OFFSET, &emptySequence, sizeof(emptySequence));
        QCOMPARE(reader.readAvailable(stop, receive), 1ULL);
        QCOMPARE(payload, QByteArray("AB"));
    }

    void unreadablePublicationDoesNotAdvanceTheReaderOrPreventStopping() {
        alignas(AdsRingControl) char memory[2 * ADS_FRAME_BYTES]{};
        auto *control = reinterpret_cast<AdsRingControl *>(memory);
        control->version = ADS_RING_VERSION;
        control->sequence = {1, 0};
        control->publication = 1; // A producer has started to publish this frame.
        const NewPacketHeader header{1, 1};
        auto *frame = memory + ADS_FRAME_BYTES;
        std::memcpy(frame, &header, sizeof(header));
        frame[sizeof(header)] = 'A';
        const __u64 sequence = 1;
        std::memcpy(frame + ADS_FRAME_SEQUENCE_OFFSET, &sequence, sizeof(sequence));

        PacketRingReader reader(memory, 2);
        std::atomic<bool> stopping{false};
        QByteArray payload;
        const auto receive = [&](const char *data, int size, AdsCaptureInfo, __u64) {
            payload.append(data, size);
        };
        QVERIFY(!reader.publication());
        QCOMPARE(reader.readAvailable(stopping, receive), 0ULL);
        QVERIFY(payload.isEmpty());
        stopping = true;
        QCOMPARE(reader.readAvailable(stopping, receive), 0ULL);
        control->publication = 2;
        stopping = false;
        QCOMPARE(reader.readAvailable(stopping, receive), 0ULL);
        QCOMPARE(payload, QByteArray("A"));
    }

    void missingConfigKeepsCallerDefaults() {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        ConfigReader config(directory.filePath("missing.conf").toStdString(), false);
        QVERIFY(!config.isOk());
        QCOMPARE(config.getGlobalProperty("number", 5), 5);
        QCOMPARE(config.getGlobalProperty("name", std::string("default")), std::string("default"));
    }

    void treeKeepsTupleKeysThroughRotationsAndIgnoresDuplicates_data() {
        QTest::addColumn<QList<int>>("order");
        QTest::newRow("left-left") << QList<int>{3, 2, 1};
        QTest::newRow("right-right") << QList<int>{1, 2, 3};
        QTest::newRow("left-right") << QList<int>{3, 1, 2};
        QTest::newRow("right-left") << QList<int>{1, 3, 2};
    }

    void treeKeepsTupleKeysThroughRotationsAndIgnoresDuplicates() {
        QFETCH(QList<int>, order);
        ConnectionTree tree;
        QVERIFY(tree.find(10, 20, 30, 2) == nullptr);
        for (const int key : order)
            tree.insertLeaf(10, 20, 30, key);
        auto *middle = tree.find(10, 20, 30, 2);
        QVERIFY(middle);
        tree.insertLeaf(10, 20, 30, 2);
        QCOMPARE(tree.find(10, 20, 30, 2), middle);
        QCOMPARE(tree.traverse(false)->port_dest, 1u);
        QCOMPARE(tree.height(middle), 2);
        QCOMPARE(tree.balanceCount(middle), 0);
        QVERIFY(middle->left && middle->right);
        QCOMPARE(middle->left->port_dest, 1u);
        QCOMPARE(middle->right->port_dest, 3u);
        QVERIFY(tree.isGreather(middle, middle->left));
        QVERIFY(!tree.isEqual(middle, middle->right));
        tree.print();
        tree.leftRootRight();
        tree.del(10, 20, 30, 1);
        QVERIFY(tree.find(10, 20, 30, 2));
        QVERIFY(tree.find(10, 20, 30, 3));
    }

    void treeDeletionPreservesKeysWhenReplacingOrRebalancingNodes_data() {
        QTest::addColumn<QList<int>>("insertions");
        QTest::addColumn<int>("removePort");
        QTest::addColumn<int>("rootPort");
        QTest::addColumn<QList<int>>("remaining");
        QTest::newRow("promote-left-child") << QList<int>{4, 2} << 4 << 2 << QList<int>{2};
        QTest::newRow("promote-right-child") << QList<int>{2, 4} << 2 << 4 << QList<int>{4};
        QTest::newRow("replace-with-predecessor") << QList<int>{4, 2, 6, 1, 3, 5, 7}
                                                << 4 << 3 << QList<int>{1, 2, 3, 5, 6, 7};
        QTest::newRow("rotate-left") << QList<int>{2, 1, 4, 3, 5}
                                    << 1 << 4 << QList<int>{2, 3, 4, 5};
        QTest::newRow("rotate-right-then-left") << QList<int>{2, 1, 4, 3}
                                               << 1 << 3 << QList<int>{2, 3, 4};
        QTest::newRow("ignore-absent-port") << QList<int>{2, 1, 3}
                                           << 5 << 2 << QList<int>{1, 2, 3};
    }

    void treeDeletionPreservesKeysWhenReplacingOrRebalancingNodes() {
        QFETCH(QList<int>, insertions);
        QFETCH(int, removePort);
        QFETCH(int, rootPort);
        QFETCH(QList<int>, remaining);
        ConnectionTree tree;
        for (int port : insertions)
            tree.insertLeaf(10, 20, 30, port);
        tree.del(10, 20, 30, removePort);
        auto *root = tree.find(10, 20, 30, rootPort);
        QVERIFY(root);
        QVERIFY(tree.height(root) > 0);
        QCOMPARE(tree.balanceCount(root), 0);

        QList<int> observed;
        const auto collect = [&observed](const auto &self, const ConnectionTreeNode *node) -> void {
            if (!node)
                return;
            self(self, node->left);
            observed.append(node->port_dest);
            self(self, node->right);
        };
        collect(collect, root);
        QCOMPARE(observed, remaining);
        for (int port : remaining)
            QVERIFY(tree.find(10, 20, 30, port));
    }

    void missingLookupLeavesBothChildLinksEmpty() {
        ConnectionTree tree;
        tree.insertLeaf(1, 2, 3, 10);
        auto *root = tree.find(1, 2, 3, 10);
        QVERIFY(root);
        QVERIFY(!tree.find(1, 2, 3, 9));
        QVERIFY(!root->left);
        QVERIFY(!tree.find(1, 2, 3, 11));
        QVERIFY(!root->right);
        QVERIFY(!tree.traverse(true));
        QVERIFY(!tree.traverse(false));
        tree.insertLeaf(1, 2, 3, 11);
        QVERIFY(tree.find(1, 2, 3, 11));
    }

    void treeOrdersAllPartsOfTheConnectionTuple() {
        ConnectionTree tree;
        ConnectionTreeNode base{};
        base.ip_src = 10;
        base.ip_dest = 20;
        base.port_src = 30;
        base.port_dest = 40;
        ConnectionTreeNode lower{};
        for (auto member : {&ConnectionTreeNode::ip_src, &ConnectionTreeNode::ip_dest,
                            &ConnectionTreeNode::port_src, &ConnectionTreeNode::port_dest}) {
            lower = base;
            --(lower.*member);
            QVERIFY(tree.isGreather(&base, &lower));
            QVERIFY(!tree.isGreather(&lower, &base));
            QVERIFY(!tree.isEqual(&lower, &base));
            tree.insertLeaf(lower.ip_src, lower.ip_dest, lower.port_src, lower.port_dest);
            const auto *saved = tree.find(lower.ip_src, lower.ip_dest, lower.port_src, lower.port_dest);
            QVERIFY(saved);
            QCOMPARE(saved->*member, lower.*member);
        }
        tree.insertLeaf(base.ip_src, base.ip_dest, base.port_src, base.port_dest);
        QVERIFY(tree.find(base.ip_src, base.ip_dest, base.port_src, base.port_dest));
    }

    void deletingSingleNodeAllowsTheTreeToBeReused() {
        ConnectionTree tree;
        tree.insertLeaf(10, 20, 30, 40);
        tree.del(10, 20, 30, 99);
        QVERIFY(tree.find(10, 20, 30, 40));
        tree.del(10, 20, 30, 40);
        const bool empty = tree.find(10, 20, 30, 40) == nullptr;
        tree.insertLeaf(10, 20, 30, 41);
        QVERIFY(empty);
        QVERIFY(tree.find(10, 20, 30, 41));
    }

    void deletingAnInternalNodeKeepsTheReplacementIdentityAndMetadata() {
        ConnectionTree tree;
        for (unsigned port : {2, 1, 3})
            tree.insertLeaf(1, 2, 3, port);
        auto *predecessor = tree.find(1, 2, 3, 1);
        char states[] = "123";
        predecessor->states = states;
        const auto firstId = predecessor->id;
        const auto lastId = tree.find(1, 2, 3, 3)->id;
        tree.del(1, 2, 3, 2);
        QCOMPARE(tree.find(1, 2, 3, 1), predecessor);
        QCOMPARE(predecessor->states, states);
        QCOMPARE(predecessor->id, firstId);
        tree.insertLeaf(1, 2, 3, 4);
        QVERIFY(tree.find(1, 2, 3, 4)->id > lastId);
    }

    void emptyTreeTraversalAndBothBalanceDirectionsAreHandled() {
        ConnectionTree tree;
        tree.leftRootRight();
        QVERIFY(!tree.traverse(false));
        ConnectionTreeNode branch[3]{};
        branch[0].right = &branch[1];
        branch[1].right = &branch[2];
        QCOMPARE(tree.balanceCount(branch), 1);
        QCOMPARE(branch[0].bal, -2);
        branch[0].right = branch[1].right = nullptr;
        branch[0].left = &branch[1];
        branch[1].left = &branch[2];
        QCOMPARE(tree.balanceCount(branch), 1);
        QCOMPARE(branch[0].bal, 2);
    }

    void deletingLeafRebalancesTheRoot() {
        ConnectionTree tree;
        for (unsigned port : {2, 1, 3, 0})
            tree.insertLeaf(1, 2, 3, port);
        tree.del(1, 2, 3, 3);
        QVERIFY(!tree.find(1, 2, 3, 3));
        for (unsigned port : {0, 1, 2})
            QVERIFY(tree.find(1, 2, 3, port));
        tree.insertLeaf(1, 2, 3, 3);
        QVERIFY(tree.find(1, 2, 3, 3));
    }

    void removingRightLeafRotatesAnImbalancedSubtreeBelowTheRoot_data() {
        QTest::addColumn<QList<int>>("rightSubtree");
        QTest::addColumn<int>("newChild");
        QTest::newRow("single-rotation") << QList<int>{5, 7} << 6;
        QTest::newRow("double-rotation") << QList<int>{7} << 7;
    }

    void removingRightLeafRotatesAnImbalancedSubtreeBelowTheRoot() {
        QFETCH(QList<int>, rightSubtree);
        QFETCH(int, newChild);
        ConnectionTree tree;
        for (int port : {4, 2, 8, 1, 3, 6, 9})
            tree.insertLeaf(10, 20, 30, port);
        for (int port : rightSubtree)
            tree.insertLeaf(10, 20, 30, port);

        tree.del(10, 20, 30, 9);
        auto *root = tree.find(10, 20, 30, 4);
        QVERIFY(root && root->right);
        QCOMPARE(root->right->port_dest, unsigned(newChild));
        QCOMPARE(tree.balanceCount(root), 0);
    }

    void factoryThreadRunsAndJoinsThroughPublicInterface() {
        auto *factory = PlatformFactory::getInstance();
        QCOMPARE(PlatformFactory::getInstance(), factory);
        std::unique_ptr<LowLevelThread> thread(factory->createLowLevelThread());
        QVERIFY(thread);
        int result = 0;
        thread->create([](void *value) -> void * {
            *static_cast<int *>(value) = 47;
            return nullptr;
        }, &result);
        thread->join();
        QCOMPARE(result, 47);

        std::unique_ptr<Service> service(factory->createService());
        QVERIFY(service);
        std::unique_ptr<Semaphore> lock(factory->createSemaphore());
        QVERIFY(lock);
        lock->open();
        lock->wait();
        lock->post();
        lock->close();
    }

    void stdThreadCanBeStartedAgainAfterJoining() {
        class CountingThread : public StdThread {
        public:
            int runs = 0;
            bool stopped() const { return is_stopped; }
        } thread;
        const auto count = [&] { ++thread.runs; };
        thread.wait();
        thread.start(count);
        thread.wait();
        QCOMPARE(thread.runs, 1);
        thread.terminate();
        QVERIFY(thread.stopped());
        thread.start(count);
        thread.wait();
        QCOMPARE(thread.runs, 2);
        QVERIFY(!thread.stopped());
    }

    void standardAndPosixThreadsRejectAnUnjoinedSecondStart() {
        std::atomic<int> runs{0};
        StdThread thread;
        const auto count = [&] { ++runs; };
        thread.start(count);
        thread.start(count);
        thread.wait();
        QCOMPARE(runs.load(), 1);
        std::unique_ptr<LowLevelThread> posix(PlatformFactory::getInstance()->createLowLevelThread());
        const auto entry = [](void *value) -> void * {
            ++*static_cast<std::atomic<int> *>(value);
            return nullptr;
        };
        posix->join();
        posix->create(entry, &runs);
        posix->create(entry, &runs);
        posix->join();
        QCOMPARE(runs.load(), 2);
    }

    void stdThreadOwnsItsOperationAndReportsWorkerExceptions() {
        std::weak_ptr<int> lifetime;
        {
            StdThread thread;
            QSignalSpy failures(&thread, &StdThread::workerFailed);
            auto operation = std::make_shared<int>(17);
            lifetime = operation;
            thread.start([operation = std::move(operation)] {
                if (*operation == 17)
                    throw std::runtime_error("controlled worker failure");
            });
            thread.wait();
            QTRY_COMPARE(failures.size(), 1);
            QCOMPARE(failures.first().first().toString(), QString("controlled worker failure"));
        }
        QVERIFY(lifetime.expired());
    }

    void failedPosixThreadCreationLeavesTheWrapperReusable() {
        std::unique_ptr<LowLevelThread> posix(PlatformFactory::getInstance()->createLowLevelThread());
        QVERIFY_EXCEPTION_THROWN(posix->create(nullptr, nullptr), std::invalid_argument);
        std::atomic<int> runs{0};
        const auto entry = [](void *value) -> void * {
            ++*static_cast<std::atomic<int> *>(value);
            return nullptr;
        };
        refuseNextThread = true;
        QVERIFY_EXCEPTION_THROWN(posix->create(entry, &runs), std::system_error);
        posix->join();
        QCOMPARE(runs.load(), 0);
        posix->create(entry, &runs);
        posix->join();
        QCOMPARE(runs.load(), 1);
    }

    void fullUnstartedPoolRejectsAnotherTaskWithoutWaiting() {
        TaskPool pool(1);
        QVERIFY(pool.addTask(new Task(1)));
        Task extra(2);
        QVERIFY(!pool.addTask(&extra));
    }

    void poolFetchesTheTaskSubmittedToItsSingleSlot() {
        TaskPool pool(0);
        Task submitted(17);
        Task *fetched = nullptr;
        QVERIFY(pool.addTask(&submitted));
        QVERIFY(pool.fetchWork(&fetched));
        QCOMPARE(fetched, &submitted);
        QCOMPARE(fetched->taskNum, 17);
        QCOMPARE(fetched->run(0), 0u);
    }

    void defaultPoolReturnsTwoQueuedTasksInOrder() {
        TaskPool pool;
        Task first(1), second(2);
        QVERIFY(pool.addTask(&first));
        QVERIFY(pool.addTask(&second));
        Task *result = nullptr;
        QVERIFY(pool.fetchWork(&result));
        QCOMPARE(result, &first);
        QVERIFY(pool.fetchWork(&result));
        QCOMPARE(result, &second);
    }

    void stoppingPoolDrainsAndJoinsItsWorkers() {
        std::atomic<int> completed{0};
        struct Count : Task {
            explicit Count(std::atomic<int> &counter) : Task(0), completed(counter) {}
            unsigned run(int) override { ++completed; return 0; }
            std::atomic<int> &completed;
        };
        TaskPool pool(2);
        pool.initialize();
        for (int i = 0; i < 10; ++i)
            QVERIFY(pool.addTask(new Count(completed)));
        pool.stopAllTasks(0);
        QCOMPARE(completed.load(), 10);
        Task afterStop(11);
        QVERIFY(!pool.addTask(&afterStop));
    }

    void stoppingUnstartedPoolRunsPreviouslyAcceptedTasks() {
        struct Count : Task {
            explicit Count(int &counter) : Task(0), completed(counter) {}
            unsigned run(int) override { ++completed; return 0; }
            int &completed;
        };
        int completed = 0;
        TaskPool pool(1);
        QVERIFY(pool.addTask(new Count(completed)));
        QVERIFY(pool.stopAllTasks());
        QCOMPARE(completed, 1);
    }

    void semaphoreCanBePostedByAnotherThreadAndPreservesTokens() {
        UnixSemaphore semaphore;
        semaphore.wait();
        std::thread producer([&] {
            semaphore.post();
            semaphore.post();
        });
        producer.join();
        semaphore.wait();
        semaphore.wait();
    }

    void namedSemaphoreHandlesShareOneCounter() {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto name = "/" + QFileInfo(directory.path()).fileName().toStdString();
        UnixSemaphore first, second;
        first.open(name);
        second.open(name);
        QCOMPARE(sem_unlink(name.c_str()), 0);
        first.wait();
        second.post();
        first.wait();
    }

    void workerCanRequestStopAndExceptionsDoNotCancelQueuedTasks() {
        struct Throws : Task {
            Throws() : Task(1) {}
            unsigned run(int) override { throw std::runtime_error("controlled task failure"); }
        };
        struct Stop : Task {
            Stop(TaskPool &owner, bool &result) : Task(2), pool(owner), stopped(result) {}
            unsigned run(int) override { stopped = pool.stopAllTasks(); return 0; }
            TaskPool &pool;
            bool &stopped;
        };
        TaskPool pool(2);
        bool stoppedInWorker = true;
        QVERIFY(pool.addTask(new Throws));
        QVERIFY(pool.addTask(new Stop(pool, stoppedInWorker)));
        pool.initialize();
        QVERIFY(pool.stopAllTasks());
        QVERIFY(!stoppedInWorker);
    }

    void poolStopDeadlineLeavesTheRunningTaskJoinable() {
        QSemaphore gate, started;
        struct Waits : Task {
            Waits(QSemaphore &gate, QSemaphore &started) : Task(0), gate(gate), started(started) {}
            unsigned run(int) override { started.release(); gate.acquire(); return 0; }
            QSemaphore &gate, &started;
        };
        TaskPool pool(1);
        pool.initialize();
        QVERIFY(pool.addTask(new Waits(gate, started)));
        const bool running = started.tryAcquire(1, 2000);
        const bool finished = running && pool.stopAllTasks(1);
        gate.release();
        QVERIFY(running);
        QVERIFY(!finished);
        QVERIFY(pool.stopAllTasks());
    }

    void unixSocketExchangesBytesAndReportsPeerShutdown() {
        int pair[2];
        QCOMPARE(socketpair(AF_UNIX, SOCK_STREAM, 0, pair), 0);
        UnixLowLevelSocket first(pair[0], "first");
        UnixLowLevelSocket second(pair[1], "second");
        second.setUnblocking(false);
        auto &writer = static_cast<LowLevelSocket &>(first);
        auto &reader = static_cast<LowLevelSocket &>(second);
        QCOMPARE(first.getAddress(), std::string("first"));
        QCOMPARE(writer.send(std::string("hello")), 5);
        std::string value;
        QCOMPARE(reader.receive(value), 5);
        QCOMPARE(value, std::string("hello"));
        const std::string binary("a\0b", 3);
        QCOMPARE(writer.send(binary), 3);
        QCOMPARE(reader.receive(value), 3);
        QCOMPARE(value, binary);
        first.close();
        QVERIFY_EXCEPTION_THROWN(second.send("X", 1), SocketException);
        QVERIFY_EXCEPTION_THROWN(reader.receive(value), SocketException);
        second.setUnblocking(true);
        QCOMPARE(reader.receive(value), 0);
        QVERIFY(value.empty());
        second.close();
        QVERIFY_EXCEPTION_THROWN(second.setUnblocking(false), SocketException);
    }

    void unixListenerAcceptsAConnectionInTemporaryDirectory() {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const std::string socketPath = directory.filePath("listener").toStdString();
        std::unique_ptr<LowLevelSocket> server(PlatformFactory::getInstance()->createLowLevelSocket());
        std::unique_ptr<LowLevelSocket> client(PlatformFactory::getInstance()->createLowLevelSocket());
        server->initialize(LowLevelSocket::AF_UNIX_, LowLevelSocket::SOCK_STREAM_, 0);
        server->setReuse(true);
        server->bindAndListen(socketPath, 0, LowLevelSocket::AF_UNIX_, 1);
        client->initialize(LowLevelSocket::AF_UNIX_, LowLevelSocket::SOCK_STREAM_, 0);
        client->connect(socketPath, 0, LowLevelSocket::AF_UNIX_);
        std::unique_ptr<LowLevelSocket> accepted(server->accept());
        QVERIFY(accepted);
        QVERIFY(accepted->getAddress().empty());
        accepted->setSendBufSize(2048);
        client->setRcvBufSize(2048);
        QCOMPARE(accepted->send(std::string("z")), 1);
        std::string reply;
        QCOMPARE(client->receive(reply), 1);
        QCOMPARE(reply, std::string("z"));
        accepted->close();
        client->close();
        server->close();
    }

    void tcpSocketRoundTripsOnLoopbackWithEitherBindOverload_data() {
        QTest::addColumn<bool>("numeric");
        QTest::newRow("string address") << false;
        QTest::newRow("numeric address") << true;
    }

    void tcpSocketRoundTripsOnLoopbackWithEitherBindOverload() {
        QFETCH(bool, numeric);
        UnixLowLevelSocket listener;
        listener.initialize(LowLevelSocket::AF_INET_, LowLevelSocket::SOCK_STREAM_, 0);
        boundPort = 0;
        if (numeric)
            listener.bindAndListen(inet_addr("127.0.0.1"), 0, LowLevelSocket::AF_INET_, 1);
        else
            listener.bindAndListen("127.0.0.1", 0, LowLevelSocket::AF_INET_, 1);
        QVERIFY(boundPort > 0);
        listener.setUnblocking(true);
        QVERIFY_EXCEPTION_THROWN(listener.accept(), SocketException);

        UnixLowLevelSocket client;
        client.initialize(LowLevelSocket::AF_INET_, LowLevelSocket::SOCK_STREAM_, 0);
        client.connect("127.0.0.1", boundPort, LowLevelSocket::AF_INET_);
        QCOMPARE(client.getAddress(), std::string("127.0.0.1"));
        std::unique_ptr<UnixLowLevelSocket> peer(listener.accept());
        QCOMPARE(peer->getAddress(), std::string("127.0.0.1"));
        QCOMPARE(client.send("X", 1), 1);
        peer->setUnblocking(false);
        char byte = 0;
        QCOMPARE(peer->receive(&byte, 1), 1);
        QCOMPARE(byte, 'X');
        QVERIFY_EXCEPTION_THROWN(client.send("", 0), SocketException);
        peer->close();
        client.close();
        listener.close();
    }

    void socketReportsUnsupportedProtocolsAndMissingEndpoints() {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        UnixLowLevelSocket client;
        client.initialize(LowLevelSocket::AF_UNIX_, LowLevelSocket::SOCK_STREAM_, 0);
        QVERIFY_EXCEPTION_THROWN(client.connect(directory.filePath("absent").toStdString(), 0,
                                                LowLevelSocket::AF_UNIX_), SocketException);
        QVERIFY_EXCEPTION_THROWN(client.bindAndListen(0, 0, LowLevelSocket::AF_UNIX_, 1),
                                 SocketException);
        QVERIFY_EXCEPTION_THROWN(client.bindAndListen(0, 0, 999, 1), SocketException);
        QVERIFY_EXCEPTION_THROWN(client.bindAndListen("ignored", 0, 999, 1), SocketException);
        QVERIFY_EXCEPTION_THROWN(client.connect("ignored", 0, 999), SocketException);
        client.close();

        UnixLowLevelSocket missing;
        missing.initialize(LowLevelSocket::AF_INET_, LowLevelSocket::SOCK_STREAM_, 0);
        QVERIFY_EXCEPTION_THROWN(missing.connect("missing.test", 0, LowLevelSocket::AF_INET_),
                                 SocketException);

        const int reserved = socket(AF_INET, SOCK_STREAM, 0);
        QVERIFY(reserved >= 0);
        sockaddr_in endpoint{};
        endpoint.sin_family = AF_INET;
        endpoint.sin_addr.s_addr = inet_addr("127.0.0.1");
        QCOMPARE(bind(reserved, reinterpret_cast<const sockaddr *>(&endpoint), sizeof(endpoint)), 0);
        const int port = boundPort;
        QVERIFY(port > 0);
        skipConnectRetryDelay = true;
        bool refused = false;
        try {
            missing.connect("127.0.0.1", port, LowLevelSocket::AF_INET_);
        } catch (const SocketException &) {
            refused = true;
        }
        skipConnectRetryDelay = false;
        QVERIFY(refused);
        QVERIFY(missing.getAddress().empty());
        QVERIFY_EXCEPTION_THROWN(missing.bindAndListen("127.0.0.1", port,
                                                      LowLevelSocket::AF_INET_, 1), SocketException);
        QVERIFY_EXCEPTION_THROWN(missing.bindAndListen(inet_addr("127.0.0.1"), port,
                                                      LowLevelSocket::AF_INET_, 1), SocketException);
        close(reserved);
        missing.close();

        UnixLowLevelSocket disconnected(-1, "");
        QVERIFY_EXCEPTION_THROWN(disconnected.send("X", 1), SocketException);
    }

    void unixSocketRejectsAnAddressOutsideSunPath() {
        UnixLowLevelSocket listener;
        listener.initialize(LowLevelSocket::AF_UNIX_, LowLevelSocket::SOCK_STREAM_, 0);
        const sockaddr_un address{};
        const std::string tooLong(sizeof(address.sun_path), 'x');
        QVERIFY_EXCEPTION_THROWN(listener.bindAndListen(tooLong, 0, LowLevelSocket::AF_UNIX_, 1),
                                 SocketException);
    }

    void socketOptionsReportKernelErrors() {
        UnixLowLevelSocket socket;
        QVERIFY_EXCEPTION_THROWN(socket.setSendBufSize(4096), SocketException);
        QVERIFY_EXCEPTION_THROWN(socket.setRcvBufSize(4096), SocketException);
        QVERIFY_EXCEPTION_THROWN(socket.setReceiveTimeout(5), SocketException);
        QVERIFY_EXCEPTION_THROWN(socket.setUnblocking(true), SocketException);
        QVERIFY(!socket.peerIsSameUser());

        socket.setReuse(true);
        QVERIFY_EXCEPTION_THROWN(socket.connect("127.0.0.1", 80, LowLevelSocket::AF_INET_), SocketException);
        QVERIFY_EXCEPTION_THROWN(socket.bindAndListen("127.0.0.1", 0, LowLevelSocket::AF_INET_, 1),
                                 SocketException);
        QVERIFY_EXCEPTION_THROWN(
            socket.bindAndListen(LowLevelSocket::INADDR_ANY_, 0, LowLevelSocket::AF_INET_, 1),
            SocketException);
    }

    void socketRejectsInvalidEndpointsAndReceiveBuffers() {
        UnixLowLevelSocket socket;
        socket.initialize(LowLevelSocket::AF_INET_, LowLevelSocket::SOCK_STREAM_, 0);
        socket.setReuse(true);
        QVERIFY_EXCEPTION_THROWN(socket.connect("127.0.0.1", -1, LowLevelSocket::AF_INET_), SocketException);
        QVERIFY_EXCEPTION_THROWN(socket.connect("127.0.0.1", 65536, LowLevelSocket::AF_INET_),
                                 SocketException);
        QVERIFY_EXCEPTION_THROWN(socket.connect("", 0, LowLevelSocket::AF_UNIX_), SocketException);
        QVERIFY_EXCEPTION_THROWN(socket.connect(std::string("a\0b", 3), 0, LowLevelSocket::AF_UNIX_),
                                 SocketException);
        QVERIFY_EXCEPTION_THROWN(socket.receive(nullptr, 1), SocketException);
        char buffer{};
        QVERIFY_EXCEPTION_THROWN(socket.receive(&buffer, 0), SocketException);
        QVERIFY(socket.getAddress().empty());
        socket.bindAndListen(inet_addr("127.0.0.1"), 0, LowLevelSocket::AF_INET_, 1);
        socket.setUnblocking(true);
        QVERIFY_EXCEPTION_THROWN(socket.accept(), SocketException);
    }

    void senderCanSignalTwiceAndReleaseItsSockets() {
        QTemporaryDir directory;
        const auto name = QFileInfo(directory.path()).fileName().toStdString();
        {
            SocketSignal waiter(name, Signal::ROLE_WAITER);
            QVERIFY(QFileInfo::exists(signalPath(name)));
            QVERIFY_EXCEPTION_THROWN(SocketSignal(name, Signal::ROLE_WAITER), SocketException);
            SocketSignal sender(name, Signal::ROLE_SENDER);
            for (int i = 0; i < 2; ++i) {
                sender.signal();
                waiter.wait();
            }
        }
        QVERIFY(!QFileInfo::exists(signalPath(name)));
    }

    void socketSignalRequiresANameWithinItsOwnDirectory() {
        for (const char *name : {"", ".", "..", "subfolder/waiter"})
            QVERIFY_EXCEPTION_THROWN(SocketSignal(name, Signal::ROLE_WAITER), SocketException);
        QTemporaryDir directory;
        const auto missing = QFileInfo(directory.path()).fileName().toStdString();
        SocketSignal sender(missing, Signal::ROLE_SENDER);
        QVERIFY_EXCEPTION_THROWN(sender.signal(), SocketException);
        QVERIFY(!QFileInfo::exists(signalPath(missing)));
    }

    void socketSignalCanRestartAfterItsPreviousWaiterExitedAbruptly() {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto name = QFileInfo(directory.path()).fileName().toStdString();
        const pid_t child = fork();
        QVERIFY(child >= 0);
        if (!child) {
            try {
                SocketSignal stale(name, Signal::ROLE_WAITER);
                std::_Exit(0);
            } catch (...) {
                std::_Exit(1);
            }
        }
        int status = 0;
        QCOMPARE(waitpid(child, &status, 0), child);
        QVERIFY(WIFEXITED(status) && !WEXITSTATUS(status));
        QVERIFY(QFileInfo::exists(signalPath(name)));
        SocketSignal waiter(name, Signal::ROLE_WAITER);
        SocketSignal sender(name, Signal::ROLE_SENDER);
        sender.signal();
        waiter.wait();
    }

    void socketSignalWaiterIgnoresAConnectionWithoutASignal() {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const QString suffix = QFileInfo(directory.path()).fileName();
        const QString path = signalPath(suffix.toStdString());
        SocketSignal waiter(suffix.toStdString(), Signal::ROLE_WAITER);
        QVERIFY(QFileInfo::exists(path));
        std::unique_ptr<LowLevelSocket> sender(PlatformFactory::getInstance()->createLowLevelSocket());
        sender->initialize(LowLevelSocket::AF_UNIX_, LowLevelSocket::SOCK_STREAM_, 0);
        sender->connect(path.toStdString(), 0, LowLevelSocket::AF_UNIX_);
        sender->close();
        QSemaphore returned;
        std::thread consumer([&] { waiter.wait(); returned.release(); });
        const bool premature = returned.tryAcquire(1, 30);
        SocketSignal actual(suffix.toStdString(), Signal::ROLE_SENDER);
        actual.signal();
        consumer.join();
        QVERIFY(!premature);
    }

    void destroyingAnOldSignalWaiterPreservesTheNewSocketAtTheSamePath() {
        QTemporaryDir directory;
        const auto name = QFileInfo(directory.path()).fileName().toStdString();
        const auto path = signalPath(name);
        auto first = std::make_unique<SocketSignal>(name, Signal::ROLE_WAITER);
        QVERIFY(QFile::remove(path));
        auto second = std::make_unique<SocketSignal>(name, Signal::ROLE_WAITER);
        first.reset();
        QVERIFY(QFileInfo::exists(path));
        second.reset();
        QVERIFY(!QFileInfo::exists(path));
    }

    void loggersPreservePrintFormattingAndAcceptSyslogMessages() {
        std::ostringstream output;
        auto *previous = std::cout.rdbuf(output.rdbuf());
        PrintfLogger printer;
        printer.log("line");
        printer.log_n('!');
        NullLogger silent;
        silent.log("ignored");
        std::cout.rdbuf(previous);
        QCOMPARE(output.str(), std::string("line\n!"));
        QCOMPARE(PrintfLogger::itos(-7), std::string("-7"));
        QCOMPARE(PrintfLogger::itos(std::numeric_limits<int>::min()),
                 std::to_string(std::numeric_limits<int>::min()));

        SyslogLogger syslog;
        syslog.setName("kohmar-characterization");
        syslog.log("100%% complete");
        QCOMPARE(loggedMessage, std::string("100%% complete"));
    }

    void syslogUsesTheIdentityOfTheLoggerThatEmittedTheMessage() {
        SyslogLogger first, second;
        first.setName(std::string(90, 'a'));
        second.setName(std::string(90, 'b'));
        first.log("first");
        QCOMPARE(loggedIdentity, std::string(90, 'a'));
        QCOMPARE(loggedMessage, std::string("first"));
        QVERIFY(activeLogIdentity == nullptr);
        second.log("second");
        QCOMPARE(loggedIdentity, std::string(90, 'b'));
        QCOMPARE(loggedMessage, std::string("second"));
        QVERIFY(activeLogIdentity == nullptr);
    }

    void rotatingAnInteriorSubtreeUpdatesAllAncestorHeights() {
        struct Tree : ConnectionTree {
            ConnectionTreeNode *top() const { return root; }
        } tree;
        for (unsigned value = 1; value <= 15; ++value)
            tree.insertLeaf(value, 0, 0, 0);
        auto *top = tree.top();
        auto *parent = top->left;
        tree.move(false, parent->left, parent);
        QCOMPARE(top->subtreeHeight, tree.height(top));
        QCOMPARE(top->bal, tree.height(top->left) - tree.height(top->right));
        for (unsigned value = 1; value <= 15; ++value)
            QVERIFY(tree.find(value, 0, 0, 0));
    }
private:
    int input = -1;
};

QTEST_GUILESS_MAIN(CommonTest)
#include "test_common.moc"
