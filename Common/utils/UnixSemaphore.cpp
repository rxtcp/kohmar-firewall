#include "UnixSemaphore.h"

#include <cerrno>
#include <fcntl.h>
#include <system_error>

UnixSemaphore::UnixSemaphore() { open(); }

void UnixSemaphore::open() {
  if (semaphore == &unnamed)
    return;
  if (sem_init(&unnamed, 0, 1) < 0)
    throw std::system_error(errno, std::generic_category(), "sem_init");
  close();
  semaphore = &unnamed;
}

void UnixSemaphore::open(std::string name) {
  if (!name.empty() && name.front() != '/')
    name.insert(name.begin(), '/');
  auto *named = sem_open(name.c_str(), O_CREAT, 0600, 1);
  if (named == SEM_FAILED)
    throw std::system_error(errno, std::generic_category(), "sem_open");
  close();
  semaphore = named;
}

void UnixSemaphore::post() {
  if (!semaphore || sem_post(semaphore) < 0)
    throw std::system_error(semaphore ? errno : EINVAL, std::generic_category(), "sem_post");
}

void UnixSemaphore::wait() {
  if (!semaphore)
    throw std::system_error(EINVAL, std::generic_category(), "sem_wait");
  while (sem_wait(semaphore) < 0) {
    if (errno != EINTR)
      throw std::system_error(errno, std::generic_category(), "sem_wait");
  }
}

void UnixSemaphore::close() {
  if (semaphore == &unnamed)
    sem_destroy(semaphore);
  else if (semaphore)
    sem_close(semaphore);
  semaphore = nullptr;
}

UnixSemaphore::~UnixSemaphore() { close(); }
