#include "local_socket.h"

#include "wire.h"
#include <QtEndian>
#include <algorithm>
#include <cerrno>
#include <iterator>
#include <sys/poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

namespace benchmark {
namespace {
using namespace std::chrono;
constexpr char path[] = "../ipc.sock";
constexpr quint32 limit = 1024 * 1024;
} // namespace

LocalSocket::~LocalSocket() { closeStream(); }

bool LocalSocket::closeStream() {
  if (fd >= 0) {
    ::shutdown(fd, SHUT_WR);
    ::close(fd);
    fd = -1;
  }
  return true;
}

bool LocalSocket::ready(short events, Clock::time_point until) {
  while (!stop.stop_requested() && Clock::now() < until) {
    pollfd watched{fd, events, 0};
    const auto timeout = std::min(ceil<milliseconds>(until - Clock::now()), milliseconds(50));
    const int status = ::poll(&watched, 1, int(std::max(timeout, milliseconds(0)).count()));
    if (status > 0)
      return watched.revents & (events | POLLHUP);
    if (status < 0 && errno != EINTR)
      return false;
  }
  failure = stop.stop_requested() ? "cancelled" : "timeout";
  return false;
}

bool LocalSocket::connect(Clock::time_point until) {
  sockaddr_un address{};
  static_assert(sizeof(path) <= sizeof(address.sun_path));
  address.sun_family = AF_UNIX;
  std::copy(std::begin(path), std::end(path), address.sun_path);
  struct stat directory {};
  if (::stat("..", &directory) || directory.st_uid != ::geteuid() || (directory.st_mode & 0777) != 0700)
    return false;
  fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
  if (fd < 0)
    return false;
  if (::connect(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) != 0) {
    if (errno != EINPROGRESS || !ready(POLLOUT, until))
      return false;
    int pending{};
    socklen_t bytes = sizeof(pending);
    if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &pending, &bytes) || pending)
      return false;
  }
  ucred peer{};
  socklen_t bytes = sizeof(peer);
  if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &bytes) || bytes != sizeof(peer) ||
      peer.uid != ::geteuid() || peer.gid != ::getegid() || peer.pid <= 0)
    return false;
  ++session;
  return true;
}

bool LocalSocket::write(const QByteArray &data, Clock::time_point until) {
  qsizetype offset = 0;
  while (offset < data.size() && ready(POLLOUT, until)) {
    const auto count = ::send(fd, data.constData() + offset, size_t(data.size() - offset), MSG_NOSIGNAL);
    if (count > 0)
      offset += count;
    else if (!count || (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK))
      break;
  }
  return offset == data.size();
}

QByteArray LocalSocket::read(qsizetype length, Clock::time_point until) {
  QByteArray data(length, Qt::Uninitialized);
  qsizetype offset = 0;
  while (offset < length && ready(POLLIN, until)) {
    const auto count = ::recv(fd, data.data() + offset, size_t(length - offset), 0);
    if (count > 0)
      offset += count;
    else if (!count || (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK))
      break;
  }
  data.resize(offset);
  return data;
}

HttpResult LocalSocket::post(const QByteArray &body, Clock::time_point end) {
  const auto start = Clock::now();
  const auto until = std::min(end, start + seconds(5));
  const bool reused = fd >= 0;
  QJsonObject trace{{"protocol", "uds"},
                    {"reused", reused},
                    {"published", false},
                    {"request_bytes", QString::number(body.size())}};
  failure.clear();
  std::optional<QJsonObject> reply;
  if (body.isEmpty() || body.size() > limit)
    failure = "body_limit";
  else if (!reused && !connect(until)) {
    if (failure.isEmpty())
      failure = "connect";
  } else {
    QByteArray header(sizeof(quint32), Qt::Uninitialized);
    qToBigEndian(quint32(body.size()), header.data());
    trace.insert("session", session);
    if (!(write(header, until) && write(body, until))) {
      if (failure.isEmpty())
        failure = "write";
    } else {
      trace.insert("published", true);
      trace.insert("request_frame_bytes", QString::number(body.size() + header.size()));
      const auto responseHeader = read(header.size(), until);
      if (responseHeader.size() == header.size()) {
        const auto length = qFromBigEndian<quint32>(responseHeader.constData());
        if (length >= 2 && length <= limit) {
#ifdef KOHMAR_WIRE_PROTO
          auto response = read(2, until);
          if (response.size() == 2 && response != QByteArray("\x08\x01", 2))
            failure = "protocol_version";
          else if (response.size() == 2 && length > 2)
            response += read(length - 2, until);
#else
          const auto response = read(length, until);
#endif
          if (failure.isEmpty() && response.size() == length) {
            trace.insert("response_bytes", QString::number(length));
            trace.insert("response_frame_bytes", QString::number(length + header.size()));
            auto decoded = wire::decode(response);
            if (decoded.isEmpty()) {
#ifdef KOHMAR_WIRE_PROTO
              failure = "protobuf_reply";
#else
              failure = "json_reply";
#endif
            } else if (decoded["version"] != 1)
              failure = "protocol_version";
            else
              reply = std::move(decoded);
          } else if (failure.isEmpty())
            failure = "truncated_body";
        } else
          failure = "body_limit";
      } else if (failure.isEmpty()) {
        failure = responseHeader.isEmpty() ? "closed" : "truncated_header";
      }
    }
  }
  const auto received = Clock::now();
  if (!reply) {
    closeStream();
    trace.insert("reason", failure);
  }
  trace.insert("response_ns", QString::number(duration_cast<nanoseconds>(received - start).count()));
  return {trace, reply, received};
}
} // namespace benchmark
