#include "benchmark/contract.h"
#include "benchmark/node_address.h"
#include <QFile>
#include <QCryptographicHash>
#include <QtTest>

namespace {
QByteArray load(const QString &name) {
    QFile file(QStringLiteral(BENCHMARK_FIXTURES "/") + name);
    if (!file.open(QIODevice::ReadOnly))
        qFatal("Missing fixture: %s", qPrintable(name));
    return file.readAll();
}
} // namespace

class BenchmarkContractTest : public QObject {
    Q_OBJECT
  private slots:
    void acceptsAndRejectsSharedCorpus() {
        benchmark::Contract contract(load("schema.json"));
        const auto cases = QJsonDocument::fromJson(load("cases.json")).array();
        QVERIFY(!cases.isEmpty());
        for (const auto &entry : cases) {
            auto row = entry.toObject();
            const auto bytes =
                row.contains("file") ? load(row["file"].toString()) : benchmark::canonical(row["value"]);
            const auto result = contract.read(row["kind"].toString(), bytes);
            if (row.contains("error")) {
                QVERIFY2(!result, bytes.constData());
                QCOMPARE(result.error(), row["error"].toString());
            } else {
                QVERIFY2(result, qPrintable(result ? QString() : result.error()));
                QCOMPARE(*result, QJsonDocument::fromJson(bytes).object());
            }
        }
    }

    void rawLengthIsCheckedBeforeHexEncoding() {
        benchmark::Contract contract(load("schema.json"));
        for (int size : {0, 65535, 65536}) {
            const auto value = benchmark::message(42, 0, 0, "bytes", size);
            QCOMPARE(value["body"].toObject()["hex"].toString().size(), size * 2);
            QCOMPARE(contract.read("message", benchmark::canonical(value)).value(), value);
        }
        QVERIFY_EXCEPTION_THROWN(benchmark::message(42, 0, 0, "bytes", 65537), std::invalid_argument);
    }

    void twoHostAddressesMustBeCanonicalPrivateIpv4() {
        for (const QString host :
             {"10.0.0.0", "10.255.255.255", "172.16.0.0", "172.31.255.255", "192.168.0.0", "192.168.255.255"})
            QVERIFY2(benchmark::isPrivateNodeAddress(host), qPrintable(host));
        for (const QString host :
             {"11.0.0.0", "172.15.255.255", "172.32.0.0", "192.169.0.0", "127.0.0.1", "169.254.1.2",
              "100.64.1.2", "fd00::1", "::ffff:10.0.0.1", "10.0.0.01", " 10.0.0.1", "invalid"})
            QVERIFY2(!benchmark::isPrivateNodeAddress(host), qPrintable(host));
    }

    void independentInputsMatchReference() {
        benchmark::Contract contract(load("schema.json"));
        auto request = contract.read("request", load("request.json")).value();
        auto profile = contract.read("profile", load("profile.json")).value();
        const auto plan = contract.resolve(request, profile).value();
        QCOMPARE(plan, contract.read("plan", load("resolved.json")).value());
        const auto again = contract.read("request", benchmark::canonical(request)).value();
        QCOMPARE(benchmark::digest(plan), benchmark::digest(contract.resolve(again, profile).value()));
        auto workload = request.value("workload").toObject();
        workload.insert("seed", "43");
        request.insert("workload", workload);
        QVERIFY(benchmark::digest(plan) != benchmark::digest(contract.resolve(request, profile).value()));
        const auto vectors = QJsonDocument::fromJson(load("vectors.json")).array();
        QVERIFY(!vectors.isEmpty());
        for (const auto &row : vectors) {
            auto ref = row.toObject();
            auto seed = ref["seed"].toString().toULongLong();
            auto repeat = ref["repeat_index"].toInt();
            for (int i = 0; i < 3; ++i)
                QCOMPARE(QString::number(benchmark::word(seed, repeat, i)),
                         ref["words"].toArray().at(i).toString());
            QCryptographicHash hash(QCryptographicHash::Sha256);
            QJsonArray schedule;
            for (int i = 0; i < ref["count"].toInt(); ++i) {
                auto msg = benchmark::message(seed, repeat, i, ref["corpus"].toString(),
                                              ref["payload_bytes"].toInt());
                auto bytes = benchmark::canonical(msg);
                QCOMPARE(contract.read("message", bytes).value(), msg);
                if (!i)
                    QCOMPARE(msg, ref["first"].toObject());
                hash.addData(bytes + '\n');
                schedule.append(QString::number(i * 1000000000LL / ref["rate"].toInt()));
            }
            QCOMPARE(QString::fromLatin1(hash.result().toHex()), ref["inputs_sha256"].toString());
            QCOMPARE(benchmark::digest(schedule), ref["schedule_sha256"].toString());
        }
    }
};

QTEST_GUILESS_MAIN(BenchmarkContractTest)
#include "test_benchmark_contract.moc"
