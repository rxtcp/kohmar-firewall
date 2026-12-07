#include "tests/support/PlatformFactory.h"
#include "tests/support/sockets/SocketSignal.h"
#include "tests/support/sockets/UnixLowLevelSocket.h"

#include <QtTest>
#include <arpa/inet.h>
#include <cstring>
#include <fcntl.h>
#include <memory>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

namespace {
int boundPort = 0;
bool skipConnectRetryDelay = false;

QString signalPath(const std::string &name) {
    return QString("/tmp/kohmar-signals-%1/%2").arg(geteuid()).arg(QString::fromStdString(name));
}
} // namespace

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

class CommonSocketTest : public QObject {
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

private:
    int input = -1;
};

QTEST_GUILESS_MAIN(CommonSocketTest)
#include "test_common_sockets.moc"
