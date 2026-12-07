#ifndef POSIXTHREAD_H_
#define POSIXTHREAD_H_

#include "LowLevelThread.h"
#include <pthread.h>

class PosixThread : public LowLevelThread {
public:
  PosixThread() = default;
  PosixThread(const PosixThread &) = delete;
  PosixThread &operator=(const PosixThread &) = delete;
  void create(void *(*threadFunc)(void *), void *param) override;
  void join() override;
  ~PosixThread() override;

private:
  pthread_t thread{};
  bool joinable = false;
};

#endif
