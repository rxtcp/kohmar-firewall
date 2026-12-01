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

#include "Logger.h"
#include <algorithm>
#include <ctime>
#include <cstring>
#include <fcntl.h>

namespace {
sockaddr_un unixAddress(const std::string &path) {
  sockaddr_un address{};
  if (path.empty() || path.size() >= sizeof(address.sun_path) || path.find('\0') != std::string::npos)
    throw SocketException("invalid Unix socket path");
  address.sun_family = AF_UNIX;
  std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
  return address;
}
}

UnixLowLevelSocket::UnixLowLevelSocket() = default;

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
  int sndsize = buf;
  setsockopt(sd, SOL_SOCKET, SO_SNDBUF, (char *)&sndsize, (int)sizeof(sndsize));
}
void UnixLowLevelSocket::setRcvBufSize(int buf) {
  int sndsize = buf;
  setsockopt(sd, SOL_SOCKET, SO_RCVBUF, (char *)&sndsize, (int)sizeof(sndsize));
}

/* send the data by socket */
int UnixLowLevelSocket::send(const char *buf, int size) {

  // sem.wait() ;
  // std::cout<<"send() calling\n" ;
  int r;

  if (sd >= 0 && size >= 0) {
    do {
      r = ::send(sd, buf, size, MSG_NOSIGNAL);
    } while (r < 0 && errno == EINTR);
  }
  else
    r = -1;

  // std::cout<<"send() called\n" ;
  // sem.post() ;
  if (r <= 0) {
    //	std::cout<<"send throw\n" ;
    throw SocketException("send");
  }
  // std::cout<<"return r\n" ;
  return r;
}

/* bind and listen in one method */
void UnixLowLevelSocket::bindAndListen(std::string address, int port,
                                       int protocol, int queueSize) {

  // if reuse is set
  if (reuse) {
    const int on = 1;
    setsockopt(sd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
  }
  // create unix domain socket or tcp socket
  switch (protocol) {
  case LowLevelSocket::AF_INET_: {
    // inet=tcp socket

    struct sockaddr_in my_addr;
    my_addr.sin_family = AF_INET;
    my_addr.sin_port = htons(port);

    my_addr.sin_addr.s_addr = inet_addr(address.c_str());

    bzero(&(my_addr.sin_zero), 8);
    if (bind(sd, (struct sockaddr *)(&my_addr), sizeof(struct sockaddr)) == -1)
      throw SocketException("bind");
  } break;
  case LowLevelSocket::AF_UNIX_: {
    // unix socket
    auto saun = unixAddress(address);
    const auto len = offsetof(sockaddr_un, sun_path) + address.size() + 1;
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
UnixLowLevelSocket *UnixLowLevelSocket::accept() {
  sockaddr_storage peer{};
  socklen_t size = sizeof(peer);
  int descriptor;
  do {
    descriptor = ::accept4(sd, reinterpret_cast<sockaddr *>(&peer), &size, SOCK_CLOEXEC);
  } while (descriptor < 0 && errno == EINTR);
  if (descriptor < 0)
    throw SocketException("accept");
  char text[INET_ADDRSTRLEN]{};
  if (peer.ss_family == AF_INET && size >= sizeof(sockaddr_in)) {
    const auto &address = reinterpret_cast<const sockaddr_in &>(peer);
    inet_ntop(AF_INET, &address.sin_addr, text, sizeof(text));
  } else if (peer.ss_family == AF_UNIX && size > offsetof(sockaddr_un, sun_path)) {
    const auto &address = reinterpret_cast<const sockaddr_un &>(peer);
    const auto length = std::min<size_t>(size - offsetof(sockaddr_un, sun_path), sizeof(address.sun_path));
    return new UnixLowLevelSocket(descriptor, std::string(address.sun_path, strnlen(address.sun_path, length)));
  }
  return new UnixLowLevelSocket(descriptor, text);
}

/*
 * connect to scoket
 */
void UnixLowLevelSocket::connect(std::string address, int port, int protocol) {
  int tries = 10;
  in_addr *inaddr = NULL;
  hostent *host = NULL;

  // if reuse
  if (reuse) {
    const int on = 1;
    setsockopt(sd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
  }

  // connect to unix or inet socket
  switch (protocol) {
  case LowLevelSocket::AF_INET_: {
    host = gethostbyname(address.c_str());
    if (host == NULL)
      throw SocketException("gethostbyname");
    inaddr = (in_addr *)host->h_addr;
    struct sockaddr_in addr{};
    addr.sin_addr = *inaddr;
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    // try for tries
    for (int i = 0; i < tries; i++) {
      if (::connect(sd, (struct sockaddr *)((&addr)), sizeof(addr)) >= 0) {
        char text[INET_ADDRSTRLEN]{};
        if (inet_ntop(AF_INET, &addr.sin_addr, text, sizeof(text)))
          this->addr = text;
        break;
      }
      sleep(1);
      if (i == tries - 1)
        throw SocketException("connect");
    }
    break;
  }
  case LowLevelSocket::AF_UNIX_: {
    auto addr = unixAddress(address);
    const auto length = offsetof(sockaddr_un, sun_path) + address.size() + 1;
    for (int i = 0; i < tries; i++) {
      if (::connect(sd, reinterpret_cast<sockaddr *>(&addr), length) >= 0)
        break;
      usleep(10);
      if (i == tries - 1)
        throw SocketException("connect");
    }

    this->addr = address.c_str(); //

  } break;

  //....
  default:
    throw SocketException("bad_socket_protocol");
  }
}

/*
 * receive the data
 */
int UnixLowLevelSocket::receive(char *buf, int size) {
  if (!buf || size <= 0)
    throw SocketException("invalid receive buffer");
  if (unblocking)
    sem.wait();
  int r;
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
void UnixLowLevelSocket::bindAndListen(int address, int port, int protocol,
                                       int queueSize) {
  // reuse
  if (reuse) {
    const int on = 1;
    setsockopt(sd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
  }

  switch (protocol) {
  case LowLevelSocket::AF_INET_: {
    struct sockaddr_in my_addr;
    my_addr.sin_family = AF_INET;
    my_addr.sin_port = htons(port);
    switch (address) {
    case LowLevelSocket::INADDR_ANY_:
      my_addr.sin_addr.s_addr = INADDR_ANY;
      break;
    default:
      my_addr.sin_addr.s_addr = address;
    }
    bzero(&(my_addr.sin_zero), 8);
    if (bind(sd, (struct sockaddr *)((&my_addr)), sizeof(struct sockaddr)) ==
        -1)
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
  setsockopt(sd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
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
