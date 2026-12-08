#ifndef UNIXLOWLEVELSOCKET_H_
#define UNIXLOWLEVELSOCKET_H_

#include "LowLevelSocket.h"
#include "UnixSemaphore.h"

#include <memory>

/*
 * Realization of abstract base class as unix socket
 */
class UnixLowLevelSocket : public LowLevelSocket {
public:
  UnixLowLevelSocket();
  // Adopts an already open socket descriptor.
  UnixLowLevelSocket(int descriptor, std::string address);
  UnixLowLevelSocket(const UnixLowLevelSocket &) = delete;
  UnixLowLevelSocket &operator=(const UnixLowLevelSocket &) = delete;
  void initialize(int domain, int type, int protocol) override;

  void setSendBufSize(int buf) override;
  void setRcvBufSize(int buf) override;

  void connect(std::string address, int port, int protocol) override;
  void bindAndListen(std::uint32_t address, int port, int protocol, int queueSize) override;
  void bindAndListen(std::string address, int port, int protocol, int queueSize) override;
  std::unique_ptr<UnixLowLevelSocket> accept();

  ssize_t send(const char *buf, std::size_t size) override;

  ssize_t receive(char *buf, std::size_t size) override;

  void setUnblocking(bool unblocking) override;

  void close() override;

  std::string &getAddress() override { return addr; }
  bool peerIsSameUser() const;
  void setReceiveTimeout(int milliseconds);

  ~UnixLowLevelSocket() override;

private:
  int sd = -1;
  std::string addr;
  UnixSemaphore sem;
};

#endif /* UNIXLOWLEVELSOCKET_H_ */
