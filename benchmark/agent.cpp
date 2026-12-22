#include "poll.h"
#include "wire.h"
#ifdef KOHMAR_ZMQ
#include "zmq_link.h"
#endif
#ifdef KOHMAR_RABBIT
#include "rabbit.h"
#endif
#ifdef KOHMAR_KAFKA
#include "kafka.h"
#endif
#ifdef KOHMAR_NATS
#include "nats_transport.h"
#endif
#ifdef KOHMAR_QUIC
#include "quic/transport.h"
#endif
#ifdef KOHMAR_MMAP
#include "ipc_ring.h"
#endif
#include <QSslSocket>
#include <optional>
#include <QCoreApplication>
#include <QCryptographicHash>
#include <QFile>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QTcpServer>
#include <QTcpSocket>
#include <array>
#include <chrono>
#if defined(KOHMAR_MQTT) || defined(KOHMAR_RABBIT) || defined(KOHMAR_KAFKA) || defined(KOHMAR_NATS)
#include <csignal>
#endif
#include <iostream>
#include <algorithm>
#include <utility>
#include <unistd.h>

namespace {
QByteArray sha(const QByteArray &input) {
  return QCryptographicHash::hash(input, QCryptographicHash::Sha256);
}

bool matchesPlan(const char *digest) {
  constexpr qint64 limit = 4 * 1024 * 1024;
  QFile plan("plan.json");
  if (!plan.open(QIODevice::ReadOnly))
    return false;
  const auto data = plan.read(limit + 1);
  return plan.error() == QFileDevice::NoError && plan.atEnd() && data.size() <= limit &&
         sha(data).toHex() == digest;
}

qint64 resolution() {
  using namespace std::chrono;
  auto step = nanoseconds::max();
  auto last = steady_clock::now();
  for (int i = 0; i < 10000; ++i) {
    const auto now = steady_clock::now();
    if (now > last)
      step = std::min(step, duration_cast<nanoseconds>(now - last));
    last = now;
  }
  return step.count();
}

class Echo {
public:
  bool listen() {
    server.setMaxPendingConnections(1);
    return server.listen(QHostAddress::LocalHost, 0);
  }
  quint16 port() const { return server.serverPort(); }

  bool link(const QByteArray &parameter) {
    const auto parts = parameter.split(':');
    if (parts.size() != 2 || parts[0] != QByteArray::number(port()) || parts[1].size() != 64 ||
        QByteArray::fromHex(parts[1]).toHex() != parts[1])
      return false;
    nonce = parts[1];
    if (!server.hasPendingConnections() && !server.waitForNewConnection(1000))
      return false;
    // QTcpServer owns the accepted socket for the entire session.
    socket = server.nextPendingConnection();
    server.close();
    if (!socket)
      return false;
    socket->setSocketOption(QAbstractSocket::LowDelayOption, 1);
    return true;
  }

  bool exchange(const QByteArray &key) {
    const auto mine = sha(nonce + key + "cpp");
    const auto other = sha(nonce + key + "java");
    if (!socket || !send(mine))
      return false;
    ++transmissions;
    if (!receive(other))
      return false;
    ++receipts;
    if (!send(other) || !receive(mine))
      return false;
    sent.addData(mine);
    received.addData(other);
    ++verified;
    return true;
  }

  void reset() {
    sent.reset();
    received.reset();
    transmissions = 0;
    receipts = 0;
    verified = 0;
  }

  void close() {
    server.close();
    if (socket)
      socket->abort();
  }

  QByteArray report() const {
    return QByteArray::number(transmissions) + ' ' + QByteArray::number(receipts) + ' ' +
           QByteArray::number(verified) + ' ' + sent.result().toHex() + ' ' + received.result().toHex();
  }

private:
  bool send(const QByteArray &out) {
    if (socket->write(out) != out.size())
      return false;
    while (socket->bytesToWrite() > 0) {
      if (!socket->waitForBytesWritten(500))
        return false;
    }
    return true;
  }

  bool receive(const QByteArray &expected) {
    while (socket->bytesAvailable() < expected.size()) {
      if (!socket->waitForReadyRead(500))
        return false;
    }
    return socket->read(expected.size()) == expected;
  }

  QTcpServer server;
  QTcpSocket *socket{};
  QCryptographicHash sent{QCryptographicHash::Sha256};
  QCryptographicHash received{QCryptographicHash::Sha256};
  QByteArray nonce;
  int transmissions{};
  int receipts{};
  int verified{};
};

class Control {
public:
  Control(QByteArray identity, QString attempt) : prefix(std::move(identity)) {
    if (QFile::exists("schema.json")) {
      QFile file("plan.json");
      if (file.open(QFile::ReadOnly))
        adapter = QJsonDocument::fromJson(file.readAll()).object()["adapter"].toString().toLatin1();
      poll.emplace(std::move(attempt),
                   adapter == "T06" || adapter == "T07" || adapter == "T12" || adapter == "T13");
    }
  }

  int run() {
    if (poll ? !benchmark::wire::supports(adapter) : !echo.listen())
      return 2;
    std::cout << prefix.constData() << "0 cpp 1 " << (poll ? adapter.constData() : "echo") << ' ' << getpid()
              << ' ' << (poll ? 0 : echo.port()) << ' ' << resolution() << std::endl;
    std::array<char, 514> line{};
    while (state != "stopped" && std::cin.getline(line.data(), line.size()))
      std::cout << respond(line.data()).constData() << std::endl;
    return state == "stopped" ? 0 : 3;
  }

private:
  QByteArray respond(const QByteArray &request) {
    if (request == previous && sequence != 0)
      return reply;
    const auto key = prefix + QByteArray::number(sequence + 1) + ' ';
    if (!request.startsWith(key))
      return "reject";
    const auto command = request.mid(key.size()).split(' ');
    if (command.size() != 2)
      return "reject";
    const auto result = apply(command[0], command[1], key);
    if (result == "reject")
      return result;
    ++sequence;
    previous = request;
    reply = key + result;
    return reply;
  }

  QByteArray apply(const QByteArray &verb, const QByteArray &parameter, const QByteArray &key) {
    if (poll) {
      const auto response = poll->apply(verb, parameter);
      if (response == "stopped")
        state = response;
      return response;
    }
    if ((verb == "warm" || verb == "sample") && state == "disconnected")
      return state;
    if (verb == "status")
      return state;
    if (verb == "stop")
      state = "stopped";
    else if (verb == "drop" || (verb == "link" && state == "prepared" && !echo.link(parameter))) {
      echo.close();
      state = "disconnected";
    } else if (verb == "link" && state == "prepared")
      state = "ready";
    else if (verb == "start" && state == "ready")
      state = "running";
    else if (verb == "reset" && state == "running") {
      echo.reset();
      state = "measuring";
    } else if ((verb == "warm" && state == "running") || (verb == "sample" && state == "measuring")) {
      if (!echo.exchange(key)) {
        echo.close();
        state = "disconnected";
      }
    } else if (verb == "drain" && state == "measuring")
      state = "drained";
    else if (verb == "report" && state == "drained") {
      state = "finished";
      return echo.report();
    } else
      return "reject";
    return state;
  }

  const QByteArray prefix;
  int sequence{};
  QByteArray previous;
  QByteArray reply;
  QByteArray state{"prepared"};
  Echo echo;
  QByteArray adapter;
  std::optional<benchmark::Poll> poll;
};
} // namespace

int main(int argc, char **argv) {
#if defined(KOHMAR_MQTT) || defined(KOHMAR_RABBIT) || defined(KOHMAR_KAFKA) || defined(KOHMAR_NATS)
  // OpenSSL can encounter a closed broker socket during a write or disconnect.
  std::signal(SIGPIPE, SIG_IGN);
#endif
  QCoreApplication app(argc, argv);
#ifdef KOHMAR_ZMQ
  if (argc == 3 && QByteArray(argv[1]) == "keys")
    return benchmark::issueCurveKeys(QString::fromLocal8Bit(argv[2])) ? 0 : 1;
#endif
#ifdef KOHMAR_MMAP
  if (argc == 4 && QByteArray(argv[1]) == "ring") {
    const QByteArray operation(argv[2]);
    bool ok = false;
    const auto generation = QByteArray(argv[3]).toUInt(&ok);
    if (ok && generation && (operation == "create" || operation == "destroy"))
      return operation == "create" ? kohmar_ring_create("ipc.ring", generation)
                                   : kohmar_ring_destroy("ipc.ring", generation);
    return 1;
  }
#endif
  if (argc == 3 && QByteArray(argv[1]) == "probe") {
    const QByteArray id(argv[2]);
#ifdef KOHMAR_ZMQ
    return benchmark::wire::supports(id) && benchmark::curveAvailable() ? 0 : 1;
#elif defined(KOHMAR_RABBIT)
    return benchmark::wire::supports(id) && benchmark::rabbitAvailable() ? 0 : 1;
#elif defined(KOHMAR_KAFKA)
    return benchmark::wire::supports(id) && benchmark::kafkaAvailable() ? 0 : 1;
#elif defined(KOHMAR_NATS)
    return benchmark::wire::supports(id) && benchmark::natsAvailable() ? 0 : 1;
#elif defined(KOHMAR_QUIC)
    return benchmark::wire::supports(id) && kohmar_quic_probe() ? 0 : 1;
#else
    const bool local = id == "T06" || id == "T07" || id == "T12";
    return benchmark::wire::supports(id) && (local || QSslSocket::supportsSsl()) ? 0 : 1;
#endif
  }
  if (argc != 5)
    return 1;
  const auto lease = QByteArray(argv[4]).toUInt();
  if (lease < 1 || lease > 280000 ||
      !QRegularExpression("^[0-9a-f-]{36}$").match(QString::fromLatin1(argv[1])).hasMatch() ||
      !QRegularExpression("^[1-9][0-9]{0,8}$").match(QString::fromLatin1(argv[2])).hasMatch() ||
      !matchesPlan(argv[3]))
    return 1;
  if (lease > 120) {
    QFile file("plan.json");
    if (!file.open(QIODevice::ReadOnly))
      return 1;
    const auto manifest = QJsonDocument::fromJson(file.readAll()).object()["manifest"].toObject();
    const auto scenario = manifest["request"].toObject()["scenario"].toObject();
    const auto duration = scenario["duration_profile"];
    const auto quotas = manifest["plan"].toObject()["settings"].toObject()["quotas"].toObject();
    if (scenario["id"] != "S10" || (duration != "24h" && duration != "72h") ||
        quotas["deadline_s"].toInt() != int(lease))
      return 1;
  }
  alarm(lease);
  const auto identity = QByteArray("1 ") + argv[1] + ' ' + argv[2] + ' ' + argv[3] + ' ';
  return Control(identity, QString::fromLatin1(argv[1])).run();
}
