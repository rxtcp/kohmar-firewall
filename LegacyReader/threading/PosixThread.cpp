#include "PosixThread.h"
#include <stdexcept>
#include <system_error>

void PosixThread::create(void *(*threadFunc)(void *), void *param) {
  if (joinable)
    return;
  if (!threadFunc)
    throw std::invalid_argument("No POSIX thread entry function");
  const int error = pthread_create(&thread, nullptr, threadFunc, param);
  if (error != 0)
    throw std::system_error(error, std::generic_category(), "pthread_create");
  joinable = true;
}

void PosixThread::join() {
  if (!joinable || pthread_equal(thread, pthread_self()))
    return;
  const int error = pthread_join(thread, nullptr);
  if (error != 0)
    throw std::system_error(error, std::generic_category(), "pthread_join");
  joinable = false;
}

PosixThread::~PosixThread() {
  if (!joinable)
    return;
  if (pthread_equal(thread, pthread_self()))
    pthread_detach(thread);
  else
    pthread_join(thread, nullptr);
}
