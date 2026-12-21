#include "sse.h"
#include "../ADS/daemon/device_protocol.h"
#include <QCryptographicHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QSslCipher>
#include <algorithm>

namespace benchmark {
namespace {
using namespace std::chrono;
constexpr qsizetype headerLimit = 16384;

int remaining(Clock::time_point end) {
  return int(std::max<qint64>(0, ceil<milliseconds>(end - Clock::now()).count()));
}
} // namespace

SseFeed::SseFeed(quint16 port, const QJsonObject &transport, std::stop_token stop, QString attempt,
                 bool reverse)
    : port(port), stop(stop), host(configureTlsSocket(socket, transport)), attempt(std::move(attempt)),
      reverse(reverse) {}

void SseFeed::reconnect() {
  socket.abort();
  input.clear();
  events.clear();
  connected = false;
}

bool SseFeed::read(Clock::time_point end) {
  while (!socket.bytesAvailable()) {
    if (stop.stop_requested() || socket.state() != QAbstractSocket::ConnectedState || remaining(end) == 0)
      return false;
    if (!socket.waitForReadyRead(std::min(remaining(end), 50)) &&
        socket.error() != QAbstractSocket::SocketTimeoutError)
      return false;
  }
  input += socket.readAll();
  return true;
}

bool SseFeed::open(Clock::time_point end) {
  reconnect();
  socket.connectToHost(host, port);
  if (!socket.waitForConnected(remaining(end)))
    return false;
  socket.startClientEncryption();
  if (!socket.waitForEncrypted(remaining(end)))
    return false;
  requestedId = lastId;
  const auto request = QByteArray("GET /benchmark/v1/sse/events HTTP/1.1\r\nHost: ") + host.toLatin1() + ":" +
                       QByteArray::number(port) +
                       "\r\nAccept: text/event-stream\r\nLast-Event-ID: " + QByteArray::number(requestedId) +
                       "\r\n\r\n";
  if (socket.write(request) != request.size())
    return false;
  auto endHeaders = input.indexOf("\r\n\r\n");
  while (endHeaders < 0 && input.size() <= headerLimit && read(end))
    endHeaders = input.indexOf("\r\n\r\n");
  if (endHeaders < 0 || endHeaders > headerLimit || !input.startsWith("HTTP/1.1 200 "))
    return false;
  const auto headers = input.first(endHeaders).toLower().split('\n');
  bool media = false;
  bool chunked = false;
  for (auto line : headers) {
    line = line.trimmed();
    if (line == "content-type: text/event-stream")
      media = true;
    if (line == "transfer-encoding: chunked")
      chunked = true;
    if (line.startsWith("content-length:") || line.startsWith("content-encoding:"))
      return false;
  }
  if (!media || !chunked)
    return false;
  input.remove(0, endHeaders + 4);
  ++session;
  connected = true;
  return true;
}

bool SseFeed::chunk(Clock::time_point end) {
  auto line = input.indexOf("\r\n");
  while (line < 0 && input.size() < 12 && read(end))
    line = input.indexOf("\r\n");
  if (line < 1 || line > 8)
    return false;
  bool ok = false;
  const auto size = input.first(line).toUInt(&ok, 16);
  if (!ok || size == 0 || size > device::maxBodyBytes)
    return false;
  const auto ending = line + 2 + size;
  while (input.size() < ending + 2 && read(end)) {
  }
  if (input.size() < ending + 2 || input.sliced(ending, 2) != "\r\n")
    return false;
  events += input.sliced(line + 2, size);
  input.remove(0, ending + 2);
  return events.size() <= device::maxBodyBytes;
}

HttpResult SseFeed::event(QByteArray frame) {
  HttpResult result{
      {{"sse_session", session},
       {"sse_resume", QString::number(requestedId)},
       {"sse_bytes", QString::number(frame.size() + 2)},
       {"sse_heartbeats", heartbeats},
       {"sse_sha256",
        QString::fromLatin1(QCryptographicHash::hash(frame + "\n\n", QCryptographicHash::Sha256).toHex())},
       {"sse_client", socket.localAddress().toString()},
       {"sse_server", socket.peerAddress().toString()},
       {"sse_tls", socket.sessionCipher().protocolString()},
       {"sse_client_port", socket.localPort()},
       {"sse_server_port", socket.peerPort()}},
      {},
      Clock::now()};
  const auto lines = frame.split('\n');
  if (lines.size() != 3 || !lines[0].startsWith("id: ") || lines[1] != "event: command" ||
      !lines[2].startsWith("data: ")) {
    result.trace.insert("sse_error", "frame");
    return result;
  }
  bool ok = false;
  const auto id = lines[0].sliced(4).toULongLong(&ok);
  if (!ok || id == 0 || QByteArray::number(id) != lines[0].sliced(4) || id < lastId || id - lastId > 1) {
    result.trace.insert("sse_error", "position");
    return result;
  }
  auto payload = QJsonDocument::fromJson(lines[2].sliced(6)).object();
  const auto commands = payload["commands"].toArray();
  const auto command = commands.isEmpty() ? QJsonObject{} : commands.first().toObject();
  const int sendIndex = command["send_index"].toInt(-1);
  if (commands.size() != 1 || payload["version"] != 1 || payload["ack_sequence"] != "0" ||
      payload["boot_id"] != attempt || command["device_id"] != "lab" || command["type"] != "policy_sync" ||
      sendIndex < 0 || (reverse && id == lastId && sendIndex <= lastSend) ||
      (reverse ? command["benchmark"].toObject()["sequence"] != QString::number(id) : id != 1)) {
    result.trace.insert("sse_error", "document");
    return result;
  }
  lastId = id;
  lastSend = sendIndex;
  result.trace.insert("sse_id", QString::number(id));
  result.trace.insert("sse_command_id", command["command_id"]);
  result.trace.insert("sse_send_index", command["send_index"]);
  result.reply = std::move(payload);
  return result;
}

HttpResult SseFeed::receive(Clock::time_point end) {
  if (!connected && !open(end)) {
    reconnect();
    return {{{"sse_error", "unavailable"}}, {}, Clock::now()};
  }
  while (remaining(end) > 0 && !stop.stop_requested()) {
    const auto boundary = events.indexOf("\n\n");
    if (boundary < 0) {
      if (chunk(end))
        continue;
      if (socket.state() != QAbstractSocket::ConnectedState || remaining(end) > 0) {
        reconnect();
        return {{{"sse_error", "closed"}}, {}, Clock::now()};
      }
      break;
    }
    auto frame = events.first(boundary);
    events.remove(0, boundary + 2);
    if (frame == ": ping") {
      ++heartbeats;
      continue;
    }
    auto result = event(std::move(frame));
    if (!result.reply)
      reconnect();
    return result;
  }
  return {{}, {}, Clock::now()};
}
} // namespace benchmark
