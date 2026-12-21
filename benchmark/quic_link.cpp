#include "quic_link.h"

#include "wire.h"
#include <QCryptographicHash>
#include <algorithm>
#include <stdexcept>

namespace benchmark {
using namespace std::chrono;

QuicLink::QuicLink(quint16 destination, std::stop_token token)
    : endpoint(kohmar_quic_client("ca.pem", "device.pem", "device.key")), port(destination), stop(token),
      reply(KOHMAR_QUIC_BODY_LIMIT, Qt::Uninitialized) {
  if (!endpoint)
    throw std::runtime_error("credential");
}

QuicLink::~QuicLink() { kohmar_quic_close(endpoint); }

int QuicLink::waitBudget(Clock::time_point end) const {
  if (stop.stop_requested())
    return 0;
  return int(std::clamp(ceil<milliseconds>(end - Clock::now()).count(), 0L, 50L));
}

bool QuicLink::establish(bool resume, Clock::time_point end) {
  if (!kohmar_quic_connect(endpoint, port, resume))
    return false;
  for (int wait = waitBudget(end); wait > 0; wait = waitBudget(end)) {
    const auto status = kohmar_quic_connected(endpoint, wait, &session, &resumed);
    if (status != 0)
      return status > 0 && bool(resumed) == resume;
  }
  return false;
}

HttpResult QuicLink::post(const QByteArray &body, Clock::time_point end, bool commands) {
  const auto opened = Clock::now();
  const auto deadline = std::min(opened + seconds(5), end);
  QJsonObject trace{{"protocol", "quic"},
                    {"security", "mtls13"},
                    {"lane", commands ? "commands" : "telemetry"},
                    {"request_bytes", QString::number(body.size())}};
  if (session < 2) {
    const bool resume = session == 1;
    trace.insert("quic_phase", resume ? "resumed" : "initial");
    if (resume) {
      bool ticket = false;
      for (int wait = waitBudget(deadline); wait > 0 && !ticket; wait = waitBudget(deadline))
        ticket = kohmar_quic_ticket_ready(endpoint, wait);
      trace.insert("ticket_wait_ns",
                   QString::number(duration_cast<nanoseconds>(Clock::now() - opened).count()));
      if (!ticket) {
        trace.insert("reason", "quic_ticket");
        return {trace, {}, Clock::now()};
      }
      kohmar_quic_disconnect(endpoint);
    }
    const auto handshake = Clock::now();
    if (!establish(resume, deadline)) {
      trace.insert("reason", "quic_handshake");
      return {trace, {}, Clock::now()};
    }
    trace.insert("handshake_ns",
                 QString::number(duration_cast<nanoseconds>(Clock::now() - handshake).count()));
  } else {
    trace.insert("quic_phase", "steady");
  }
  trace.insert("session", session);
  trace.insert("resumed", bool(resumed));
  const auto sent = Clock::now();
  const auto request = kohmar_quic_request(endpoint, commands ? KOHMAR_QUIC_COMMANDS : KOHMAR_QUIC_TELEMETRY,
                                           const_cast<char *>(body.constData()), int(body.size()));
  std::optional<QJsonObject> answer;
  if (request > 0) {
    int64_t stream{};
    for (int wait = waitBudget(deadline); wait > 0; wait = waitBudget(deadline)) {
      const auto count = kohmar_quic_reply(endpoint, request, reply.data(), int(reply.size()), wait, &stream);
      if (count < 0)
        break;
      if (count == 0)
        continue;
      const auto bytes = QByteArray::fromRawData(reply.constData(), count);
      auto decoded = wire::decode(bytes);
      if (!decoded.isEmpty())
        answer = std::move(decoded);
      trace.insert("stream_id", QString::number(stream));
      trace.insert("response_bytes", QString::number(count));
      trace.insert("request_frame_bytes", QString::number(body.size() + 5));
      trace.insert("response_frame_bytes", QString::number(count + 5));
      trace.insert("request_sha256",
                   QString::fromLatin1(QCryptographicHash::hash(body, QCryptographicHash::Sha256).toHex()));
      trace.insert("response_sha256",
                   QString::fromLatin1(QCryptographicHash::hash(bytes, QCryptographicHash::Sha256).toHex()));
      break;
    }
  }
  const auto received = Clock::now();
  if (!answer) {
    if (request > 0)
      kohmar_quic_abort(endpoint, request);
    trace.insert("reason", stop.stop_requested() ? "cancelled" : "quic_stream");
  }
  trace.insert("response_ns", QString::number(duration_cast<nanoseconds>(received - sent).count()));
  return {trace, answer, received};
}

bool QuicLink::closeStream() {
  kohmar_quic_disconnect(endpoint);
  return true;
}
} // namespace benchmark
