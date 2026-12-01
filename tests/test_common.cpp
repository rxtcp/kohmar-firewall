#include "Common/ConnectionTree.h"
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
#include <cstring>
#include <fcntl.h>
#include <memory>
#include <sstream>
#include <sys/socket.h>
#include <iostream>
#include <atomic>
#include <unistd.h>

namespace {
int boundPort = 0;
bool skipConnectRetryDelay = false;
}

extern "C" {
int __real_bind(int, const sockaddr *, socklen_t);
unsigned __real_sleep(unsigned);
hostent *__real_gethostbyname(const char *);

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
}

class CommonTest : public QObject {
    Q_OBJECT

private slots:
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
        QVERIFY(writeFile(path, "# comment\r\n amount = 42ms \r\n"
                                "invalid=nope\niface=eth0\n"
                                "<device capture>\niface=lo\nname=test\n</device>\n"
                                "iface=wlan0\n"));
        ConfigReader config(path.toStdString(), false);
        QVERIFY(config.isOk());
        QCOMPARE(config.getGlobalProperty("amount", -1), 42);
        QCOMPARE(config.getGlobalProperty("invalid", -1), 0);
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
        config.getAllSectionProperties("capture", properties);
        QCOMPARE(properties.size(), size_t(2));
        config.getAllPropertiesForSectionWithGlobal("capture", properties);
        QCOMPARE(properties.size(), size_t(4));
        QCOMPARE(properties.at("iface"), std::string("lo"));
        QCOMPARE(properties.at("name"), std::string("test"));

        QVERIFY(writeFile(path, "iface=lo\n"));
        QVERIFY(config.readConfig(false));
        QCOMPARE(config.getGlobalProperty("iface", std::string()), std::string("lo"));
        QCOMPARE(config.getGlobalProperty("amount", -1), 42);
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
        lock->open("unused");
        lock->wait();
        lock->post();
        lock->close();
    }

    void stdThreadCanBeStartedAgainAfterJoining() {
        class CountingThread : public StdThread {
        public:
            int runs = 0;
            bool stopped() const { return is_stopped; }
        private:
            void run() override { ++runs; }
        } thread;
        thread.wait();
        thread.start();
        thread.wait();
        QCOMPARE(thread.runs, 1);
        thread.terminate();
        QVERIFY(thread.stopped());
        thread.start();
        thread.wait();
        QCOMPARE(thread.runs, 2);
        QVERIFY(!thread.stopped());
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
        first.close();
        QVERIFY_EXCEPTION_THROWN(reader.receive(value), SocketException);
        second.setUnblocking(true);
        QCOMPARE(reader.receive(value), 0);
        QVERIFY(value.empty());
        second.close();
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
        QCOMPARE(missing.getAddress(), std::string("127.0.0.1"));
        QVERIFY_EXCEPTION_THROWN(missing.bindAndListen("127.0.0.1", port,
                                                      LowLevelSocket::AF_INET_, 1), SocketException);
        QVERIFY_EXCEPTION_THROWN(missing.bindAndListen(inet_addr("127.0.0.1"), port,
                                                      LowLevelSocket::AF_INET_, 1), SocketException);
        close(reserved);
        missing.close();

        UnixLowLevelSocket disconnected(-1, "");
        QVERIFY_EXCEPTION_THROWN(disconnected.send("X", 1), SocketException);
    }

    void senderCanSignalTwiceAndReleaseItsSockets() {
        QTemporaryDir directory;
        const auto name = QFileInfo(directory.path()).fileName().toStdString();
        {
            SocketSignal waiter(name, Signal::ROLE_WAITER);
            SocketSignal sender(name, Signal::ROLE_SENDER);
            for (int i = 0; i < 2; ++i) {
                sender.signal();
                waiter.wait();
            }
        }
        QVERIFY(!QFileInfo::exists(QString::fromStdString("/tmp/signal_" + name)));
    }

    void socketSignalWaiterAcceptsALocalConnection() {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const QString suffix = QFileInfo(directory.path()).fileName();
        const QString path = "/tmp/signal_" + suffix;
        SocketSignal waiter(suffix.toStdString(), Signal::ROLE_WAITER);
        QVERIFY(QFileInfo::exists(path));
        std::unique_ptr<LowLevelSocket> sender(PlatformFactory::getInstance()->createLowLevelSocket());
        sender->initialize(LowLevelSocket::AF_UNIX_, LowLevelSocket::SOCK_STREAM_, 0);
        sender->connect(path.toStdString(), 0, LowLevelSocket::AF_UNIX_);
        waiter.wait();
        sender->close();
        QVERIFY(QFile::remove(path));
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

        SyslogLogger syslog;
        syslog.setName("kohmar-characterization");
        syslog.log("logger smoke check");
    }
private:
    int input = -1;
};

QTEST_GUILESS_MAIN(CommonTest)
#include "test_common.moc"
