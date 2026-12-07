#include "Capture/packet_receiver.h"
#include "receiver_files.h"

#include <QtTest>
#include <cerrno>
#include <functional>
#include <system_error>

namespace {
thread_local int startsBeforeFailure = -1;
}

extern "C" {
void __real__ZN9StdThread5startESt8functionIFvvEE(StdThread *, std::function<void()>);

void __wrap__ZN9StdThread5startESt8functionIFvvEE(StdThread *thread, std::function<void()> start) {
    if (startsBeforeFailure == 0) {
        startsBeforeFailure = -1;
        throw std::system_error(EAGAIN, std::generic_category());
    }
    if (startsBeforeFailure > 0)
        --startsBeforeFailure;
    __real__ZN9StdThread5startESt8functionIFvvEE(thread, std::move(start));
}
}

class ReceiverCaptureTest : public QObject {
    Q_OBJECT

  private slots:
    void failedCaptureWorkerStartupStopsTheWorkerThatAlreadyStarted() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        QVERIFY(writeFile("readerd.conf", "max_buffer_memory=8192\nlogging=off\n"));
        PacketReceiver receiver;
        startsBeforeFailure = 1;
        receiver.run();
        QCOMPARE(startsBeforeFailure, -1);
        QVERIFY(receiver.captureError().contains("Cannot start packet capture workers"));
        receiver.stop();
    }

    void malformedCaptureSettingsAreReportedBeforeWorkerStartup_data() {
        QTest::addColumn<QByteArray>("setting");
        QTest::newRow("buffer-size") << QByteArray("max_buffer_memory=100oops");
        QTest::newRow("negative-poll-delay") << QByteArray("buffer_delay=-1");
        QTest::newRow("excessive-poll-delay") << QByteArray("buffer_delay=60001");
        QTest::newRow("unknown-option") << QByteArray("buffer_dealy=10");
        QTest::newRow("logging") << QByteArray("logging=unknown");
    }

    void malformedCaptureSettingsAreReportedBeforeWorkerStartup() {
        QFETCH(QByteArray, setting);
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeReceiverFiles(receiverSettings));
        QVERIFY(writeFile("readerd.conf", setting + '\n'));
        PacketReceiver receiver;
        receiver.run();
        const auto key = QString::fromLatin1(setting.left(setting.indexOf('=')));
        QVERIFY2(receiver.captureError().contains(key), qPrintable(receiver.captureError()));
    }
};

QTEST_GUILESS_MAIN(ReceiverCaptureTest)
#include "test_receiver_capture.moc"
