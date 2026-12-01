#include "UnixSemaphore.h"

#include <fcntl.h>
#include <pthread.h>

#include <stdio.h>
#include <stdlib.h>
#include <system_error>
/*
 * create mutex
 */
UnixSemaphore::UnixSemaphore() {
  const int error = pthread_mutex_init(&cs_mutex, nullptr);
  if (error)
    throw std::system_error(error, std::generic_category(), "pthread_mutex_init");
}

/*
 *  post=mutex unlock
 */
void UnixSemaphore::post() {
  const int error = pthread_mutex_unlock(&cs_mutex);
  if (error)
    throw std::system_error(error, std::generic_category(), "pthread_mutex_unlock");
}

void UnixSemaphore::close() {}

void UnixSemaphore::open(std::string name) { (void)name; }

/*
 * wait = mutex lock
 */
void UnixSemaphore::wait() {
  const int error = pthread_mutex_lock(&cs_mutex);
  if (error)
    throw std::system_error(error, std::generic_category(), "pthread_mutex_lock");
}

UnixSemaphore::~UnixSemaphore() {
  pthread_mutex_destroy(&cs_mutex);
}
