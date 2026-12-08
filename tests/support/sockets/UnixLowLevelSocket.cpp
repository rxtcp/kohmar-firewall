#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <wait.h>

#include <iostream>

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>

#include "UnixLowLevelSocket.h"

#include "../../../Platform/logging/Logger.h"
#include <algorithm>
#include <chrono>
#include <ctime>
#include <cstring>
#include <fcntl.h>
#include <memory>
#include <poll.h>
#include <limits>
#include <utility>

namespace {
sockaddr_un unixAddress(const std::string &path) {
  sockaddr_un address{};
  if (path.empty() || path.size() >= sizeof(address.sun_path) || path.find('\0') != std::string::npos)
    throw SocketException("invalid Unix socket path");
  address.sun_family = AF_UNIX;
  std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
  return address;
}

using Clock = std::chrono::steady_clock;

int connectWithin(int fd, const sockaddr *address, socklen_t size, Clock::time_point deadline) {
  const int flags = fcntl(fd, F_GETFL);
  if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0)
    throw SocketException("set nonblocking connect", errno);

  int error = ::connect(fd, address, size) < 0 ? errno : 0;
  if (error == EINPROGRESS || error == EINTR || error == EALREADY) {
    pollfd pending{fd, POLLOUT, 0};
    for (;;) {
      const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now()).count();
      if (remaining <= 0) {
        error = ETIMEDOUT;
        break;
      }
      const int ready =
          poll(&pending, 1,
               static_cast<int>(std::min(remaining, decltype(remaining){std::numeric_limits<int>::max()})));
      if (ready < 0 && errno == EINTR)
        continue;
      if (ready != 1) {
        error = ready < 0 ? errno : ETIMEDOUT;
        break;
      }
      socklen_t length = sizeof(error);
      if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length) < 0)
        error = errno;
      break;
    }
  }
  if (fcntl(fd, F_SETFL, flags) < 0)
    throw SocketException("restore socket flags", errno);
  return error;
}
}

UnixLowLevelSocket::UnixLowLevelSocket() = default;

UnixLowLevelSocket::UnixLowLevelSocket(int descriptor, std::string address)
    : sd(descriptor), addr(std::move(address)) {}

bool UnixLowLevelSocket::peerIsSameUser() const {
  struct ucred credentials{};
  socklen_t size = sizeof(credentials);
  return getsockopt(sd, SOL_SOCKET, SO_PEERCRED, &credentials, &size) == 0 &&
         size == sizeof(credentials) && credentials.uid == geteuid();
}

void UnixLowLevelSocket::setReceiveTimeout(int milliseconds) {
  const timeval timeout{milliseconds / 1000, (milliseconds % 1000) * 1000};
  if (setsockopt(sd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0)
    throw SocketException("setsockopt SO_RCVTIMEO");
}

void UnixLowLevelSocket::setSendBufSize(int buf) {
  if (setsockopt(sd, SOL_SOCKET, SO_SNDBUF, &buf, sizeof(buf)) < 0)
    throw SocketException("setsockopt SO_SNDBUF", errno);
}
void UnixLowLevelSocket::setRcvBufSize(int buf) {
  if (setsockopt(sd, SOL_SOCKET, SO_RCVBUF, &buf, sizeof(buf)) < 0)
    throw SocketException("setsockopt SO_RCVBUF", errno);
}

/* send the data by socket */
ssize_t UnixLowLevelSocket::send(const char *buf, std::size_t size) {
    if (sd < 0)
        throw SocketException("send");
    ssize_t written;
    do {
        written = ::send(sd, buf, size, MSG_NOSIGNAL);
    } while (written < 0 && errno == EINTR);
    if (written <= 0)
        throw SocketException("send");
    return written;
}

/* bind and listen in one method */
void UnixLowLevelSocket::bindAndListen(std::string address, int port,
                                       int protocol, int queueSize) {

  // if reuse is set
  if (reuse) {
    const int on = 1;
    if (setsockopt(sd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) < 0)
      throw SocketException("setsockopt SO_REUSEADDR", errno);
  }
  // create unix domain socket or tcp socket
  switch (protocol) {
  case LowLevelSocket::AF_INET_: {
    // inet=tcp socket

    struct sockaddr_in my_addr;
    my_addr.sin_family = AF_INET;
    if (!std::in_range<std::uint16_t>(port))
        throw SocketException("invalid socket port");
    my_addr.sin_port = htons(static_cast<std::uint16_t>(port));

    my_addr.sin_addr.s_addr = inet_addr(address.c_str());

    bzero(&(my_addr.sin_zero), 8);
    if (bind(sd, (struct sockaddr *)(&my_addr), sizeof(struct sockaddr)) == -1)
      throw SocketException("bind");
  } break;
  case LowLevelSocket::AF_UNIX_: {
    // unix socket
    auto saun = unixAddress(address);
    const auto len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + address.size() + 1);
    if (bind(sd, (struct sockaddr *)(&saun), len) < 0)
      throw SocketException("bind");
  } break;
    //....
  default:
    throw SocketException("bind_unknown_protocol");
  }

  // listen
  if (listen(sd, queueSize) == -1) {
    throw SocketException("listen");
  }
}

/*
 * accept new socket connection and return client socket
 */
std::unique_ptr<UnixLowLevelSocket> UnixLowLevelSocket::accept() {
    auto accepted = std::make_unique<UnixLowLevelSocket>();
    sockaddr_storage peer{};
    socklen_t size = sizeof(peer);
    int descriptor;
    do {
        descriptor = ::accept4(sd, reinterpret_cast<sockaddr *>(&peer), &size, SOCK_CLOEXEC);
    } while (descriptor < 0 && errno == EINTR);
    if (descriptor < 0)
        throw SocketException("accept");
    accepted->sd = descriptor;
    char text[INET_ADDRSTRLEN]{};
    if (peer.ss_family == AF_INET && size >= sizeof(sockaddr_in)) {
        const auto &address = reinterpret_cast<const sockaddr_in &>(peer);
        inet_ntop(AF_INET, &address.sin_addr, text, sizeof(text));
    } else if (peer.ss_family == AF_UNIX && size > offsetof(sockaddr_un, sun_path)) {
        const auto &address = reinterpret_cast<const sockaddr_un &>(peer);
        const auto length =
            std::min<size_t>(size - offsetof(sockaddr_un, sun_path), sizeof(address.sun_path));
        accepted->addr.assign(address.sun_path, strnlen(address.sun_path, length));
        return accepted;
    }
    accepted->addr = text;
    return accepted;
}

void UnixLowLevelSocket::connect(std::string address, int port, int protocol) {
  const int on = 1;
  if (reuse && setsockopt(sd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) < 0)
    throw SocketException("setsockopt SO_REUSEADDR", errno);

  if (protocol == AF_UNIX_) {
    const auto endpoint = unixAddress(address);
    const auto length = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + address.size() + 1);
    const auto error = connectWithin(sd, reinterpret_cast<const sockaddr *>(&endpoint), length,
                                     Clock::now() + std::chrono::seconds(2));
    if (error)
      throw SocketException("connect " + address, error);
    addr = std::move(address);
    return;
  }
  if (protocol != AF_INET_ || port < 0 || port > 65535)
    throw SocketException("invalid socket protocol or port");

  addrinfo hints{};
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo *resolved = nullptr;
  const auto service = std::to_string(port);
  const auto lookup = getaddrinfo(address.c_str(), service.c_str(), &hints, &resolved);
  if (lookup)
    throw SocketException("resolve " + address + ": " + gai_strerror(lookup));
  std::unique_ptr<addrinfo, decltype(&freeaddrinfo)> endpoints(resolved, freeaddrinfo);
  const auto deadline = Clock::now() + std::chrono::seconds(2);
  int error = EHOSTUNREACH;
  for (auto *endpoint = endpoints.get(); endpoint && Clock::now() < deadline; endpoint = endpoint->ai_next) {
    if (endpoint->ai_family != AF_INET || endpoint->ai_addrlen < sizeof(sockaddr_in))
      continue;
    error = connectWithin(sd, endpoint->ai_addr, endpoint->ai_addrlen, deadline);
    if (!error) {
      char text[INET_ADDRSTRLEN]{};
      const auto *ipv4 = reinterpret_cast<const sockaddr_in *>(endpoint->ai_addr);
      if (inet_ntop(AF_INET, &ipv4->sin_addr, text, sizeof(text)))
        addr = text;
      return;
    }
    if (endpoint->ai_next) {
      const sockaddr disconnected{AF_UNSPEC, {}};
      if (::connect(sd, &disconnected, sizeof(disconnected)) < 0)
        break;
    }
  }
  throw SocketException("connect " + address, error);
}

/*
 * receive the data
 */
ssize_t UnixLowLevelSocket::receive(char *buf, std::size_t size) {
    if (!buf || size <= 0)
        throw SocketException("invalid receive buffer");
    if (unblocking)
        sem.wait();
    ssize_t r;
    do {
        r = recv(sd, buf, size, 0);
    } while (r < 0 && errno == EINTR);
    if (unblocking) {
        sem.post();
    } else if (r <= 0) {
        throw SocketException("recv");
    }
    return r;
}

/*
 * set unblocking or sync mode (default)
 */
void UnixLowLevelSocket::setUnblocking(bool unblocking) {
  const int flags = fcntl(sd, F_GETFL);
  if (flags < 0 || fcntl(sd, F_SETFL, unblocking ? flags | O_NONBLOCK : flags & ~O_NONBLOCK) < 0)
    throw SocketException(std::string("fcntl: ") + strerror(errno));
  this->unblocking = unblocking;
}

/*
 *bind and listen with int address (can listen to all interfaces) - see string
 *version
 */
void UnixLowLevelSocket::bindAndListen(std::uint32_t address, int port, int protocol, int queueSize) {
    // reuse
    if (reuse) {
        const int on = 1;
        if (setsockopt(sd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) < 0)
            throw SocketException("setsockopt SO_REUSEADDR", errno);
    }

    switch (protocol) {
    case LowLevelSocket::AF_INET_: {
        struct sockaddr_in my_addr;
        my_addr.sin_family = AF_INET;
        if (!std::in_range<std::uint16_t>(port))
            throw SocketException("invalid socket port");
        my_addr.sin_port = htons(static_cast<std::uint16_t>(port));
        switch (address) {
        case LowLevelSocket::INADDR_ANY_:
            my_addr.sin_addr.s_addr = INADDR_ANY;
            break;
        default:
            my_addr.sin_addr.s_addr = address;
        }
        bzero(&(my_addr.sin_zero), 8);
        if (bind(sd, (struct sockaddr *)((&my_addr)), sizeof(struct sockaddr)) == -1)
            throw SocketException("bind");
    } break;
    case LowLevelSocket::AF_UNIX_: {
        throw SocketException("not implemented");
    } break;
        //....
    default:
        throw SocketException("bind_unknown_protocol");
    }

    if (listen(sd, queueSize) == -1) {
        throw SocketException("listen");
    }
}

/*
 * init socket
 */
void UnixLowLevelSocket::initialize(int domain, int type, int protocol) {

  // create semaphore - we can use platform factory-but we work on unix version
  // now
  close();
  addr.clear();
  sem.open();

  unblocking = false;

  int sdomain, stype;

  // set params
  switch (domain) {
  case LowLevelSocket::AF_INET_:
    sdomain = AF_INET;
    break;
  case LowLevelSocket::AF_UNIX_:
    sdomain = AF_UNIX;

    break;
    //...
  default:
    sdomain = AF_INET;
  }

  switch (type) {
  case LowLevelSocket::SOCK_STREAM_:
    stype = SOCK_STREAM;
    break;
  default:
    stype = SOCK_STREAM;
  }

  sd = socket(sdomain, stype | SOCK_CLOEXEC, protocol);
  if (sd < 0)
    throw SocketException("socket");

  const int on = 1;
  if (setsockopt(sd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) < 0) {
    const auto error = errno;
    close();
    throw SocketException("setsockopt SO_REUSEADDR", error);
  }
}
/*
 * close socket
 */
void UnixLowLevelSocket::close() {
  if (sd >= 0) {
    ::close(sd);
    sd = -1;
  }
}

UnixLowLevelSocket::~UnixLowLevelSocket() { close(); }
