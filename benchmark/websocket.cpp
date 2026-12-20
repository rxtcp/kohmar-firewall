#include "websocket.h"
#include "wire.h"
#include "../ADS/daemon/device_protocol.h"
#include <QCryptographicHash>
#include <QRandomGenerator>
#include <QtEndian>
#include <array>

namespace benchmark::websocket {
namespace {
using namespace std::chrono;
QByteArray take(QSslSocket &socket, qsizetype size, Clock::time_point end) {
  QByteArray result;
  while (result.size() < size) {
    auto wait = ceil<milliseconds>(end - Clock::now()).count();
    if (wait <= 0 || (!socket.bytesAvailable() && !socket.waitForReadyRead(int(wait))))
      return {};
    result += socket.read(size - result.size());
  }
  return result;
}

QByteArray frame(int opcode, QByteArray body, bool last = true) {
  QByteArray packet(1, char((last ? 128 : 0) | opcode));
  if (body.size() < 126) {
    packet += char(128 | body.size());
  } else {
    const bool wide = body.size() > 65535;
    packet += char(wide ? 255 : 254);
    for (int shift = wide ? 56 : 8; shift >= 0; shift -= 8)
      packet += char(quint64(body.size()) >> shift);
  }
  const auto mask = QRandomGenerator::system()->generate();
  auto bytes = reinterpret_cast<const char *>(&mask);
  packet.append(bytes, 4);
  for (qsizetype i = 0; i < body.size(); ++i)
    body[i] ^= bytes[i % 4];
  return packet + body;
}
} // namespace

bool upgrade(QSslSocket &socket, const QByteArray &host, Clock::time_point end) {
  std::array<quint32, 4> random{};
  QRandomGenerator::system()->generate(random.begin(), random.end());
  auto key = QByteArray(reinterpret_cast<const char *>(random.data()), sizeof random).toBase64();
  auto header =
      QByteArray("GET /benchmark/v1/stream HTTP/1.1\r\nHost: ") + host +
      "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " +
      key + "\r\n\r\n";
  if (socket.write(header) != header.size())
    return false;
  QByteArray response;
  while (!response.endsWith("\r\n\r\n")) {
    auto byte = take(socket, 1, end);
    if (byte.isEmpty() || response.size() >= 16384)
      return false;
    response += byte;
  }
  // The protocol constant and SHA-1 transform are specified by RFC 6455 section 4.2.2.
  auto accept =
      QCryptographicHash::hash(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11", QCryptographicHash::Sha1)
          .toBase64();
  return response == "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: "
                     "Upgrade\r\nSec-WebSocket-Accept: " +
                         accept + "\r\n\r\n";
}

QByteArray exchange(QSslSocket &socket, const QByteArray &body, QJsonObject &trace, Clock::time_point end) {
  // Exercise reassembly inside a UTF-8 code point when the corpus has one.
  qsizetype cut = body.size() / 2;
  if (wire::opcode == 1) {
    for (qsizetype i = 1; i < body.size(); ++i)
      if ((body[i] & 0xc0) == 0x80) {
        cut = i;
        break;
      }
  }
  auto packet = frame(wire::opcode, body.first(cut), false) + frame(0, body.sliced(cut));
  trace.insert("request_frame_bytes", QString::number(packet.size()));
  trace.insert("opcode", wire::opcode);
  if (socket.write(packet) != packet.size())
    return {};
  QByteArray message;
  qsizetype bytes = 0;
  bool first = true;
  int controls = 0;
  for (int count = 0; count < 128; ++count) {
    auto header = take(socket, 2, end);
    if (header.size() != 2 || (header[0] & 112) || (header[1] & 128))
      return {};
    bool last = header[0] & 128;
    int type = header[0] & 15;
    quint64 length = header[1] & 127;
    if (type >= 8 && (!last || length > 125))
      return {};
    int extra = length == 126 ? 2 : length == 127 ? 8 : 0;
    if (extra) {
      auto digits = take(socket, extra, end);
      if (digits.size() != extra)
        return {};
      length = extra == 2 ? qFromBigEndian<quint16>(digits.constData())
                          : qFromBigEndian<quint64>(digits.constData());
      if (length < (extra == 2 ? 126u : 65536u))
        return {};
    }
    if (length > quint64(device::maxBodyBytes - message.size()))
      return {};
    auto part = take(socket, qsizetype(length), end);
    if (quint64(part.size()) != length)
      return {};
    if (type == 9 || type == 10) {
      ++controls;
      if (type == 9)
        socket.write(frame(10, part));
      continue;
    }
    if (type != (first ? wire::opcode : 0))
      return {};
    first = false;
    bytes += 2 + extra + part.size();
    message += part;
    if (last) {
      trace.insert("response_frame_bytes", QString::number(bytes));
      trace.insert("controls", controls);
      trace.insert("response_bytes", QString::number(message.size()));
      trace.insert("http", "WebSocket/13");
      return message;
    }
  }
  return {};
}

bool close(QSslSocket &socket) {
  const auto packet = frame(8, QByteArray::fromHex("03e8"));
  return socket.write(packet) == packet.size() &&
         take(socket, 4, Clock::now() + milliseconds(500)) == QByteArray::fromHex("880203e8");
}
} // namespace benchmark::websocket
