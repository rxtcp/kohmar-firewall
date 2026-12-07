#include "Runtime/data/ads_paths.h"
#include "temporary_files.h"

#include <QStandardPaths>
#include <QtTest>

class AdsPathsTest : public QObject {
    Q_OBJECT

  private slots:
    void workingOverridePrefersLocalDatabaseThenLegacyThenSourceTemplate() {
        TemporaryWorkingDirectory work;
        QVERIFY(work.enter("ADS"));
        QVERIFY(writeFile("readerd.conf", ""));
        QVERIFY(QDir().mkpath("assets"));
        QVERIFY(QDir().mkpath("../Common"));
        QVERIFY(writeFile("assets/db_firewall.sqlite", "source"));
        QVERIFY(writeFile("../Common/db_firewall.sqlite", "legacy"));
        QVERIFY(writeFile("db_firewall.sqlite", "local"));

        const AdsPaths paths;
        QCOMPARE(readFile(paths.database()), QByteArray("local"));
        QCOMPARE(paths.defaultDatabase(), paths.database());
        QVERIFY(QFile::remove("db_firewall.sqlite"));
        QCOMPARE(readFile(paths.database()), QByteArray("legacy"));
        QCOMPARE(paths.defaultDatabase(), paths.database());
        QVERIFY(QFile::remove("../Common/db_firewall.sqlite"));
        QCOMPARE(readFile(paths.database()), QByteArray("source"));
        QCOMPARE(paths.defaultDatabase(), paths.database());
    }

    void directLibraryCallUsesLocalDatabaseAndCliUsesUserDataWithoutOverride() {
        TemporaryWorkingDirectory work;
        QVERIFY(work.enter("unrelated"));
        QVERIFY(QDir().mkpath("../Common"));
        QVERIFY(writeFile("../Common/db_firewall.sqlite", "legacy"));
        QVERIFY(writeFile("db_firewall.sqlite", "local"));

        const AdsPaths paths;
        const QDir state(QStandardPaths::writableLocation(QStandardPaths::AppDataLocation));
        QCOMPARE(paths.defaultDatabase(), state.filePath("db_firewall.sqlite"));
        QCOMPARE(readFile(paths.database()), QByteArray("local"));
        QVERIFY(QFile::remove("db_firewall.sqlite"));
        QCOMPARE(readFile(paths.database()), QByteArray("legacy"));
        QVERIFY(QFile::remove("../Common/db_firewall.sqlite"));
        QCOMPARE(paths.database(), QDir::current().filePath("db_firewall.sqlite"));
    }
};

QTEST_GUILESS_MAIN(AdsPathsTest)
#include "test_ads_paths.moc"
