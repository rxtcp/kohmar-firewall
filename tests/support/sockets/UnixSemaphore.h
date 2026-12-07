#ifndef UNIXSEMAPHORE_H_
#define UNIXSEMAPHORE_H_

#include "Semaphore.h"

#include <semaphore.h>

class UnixSemaphore : public Semaphore {
public:
  UnixSemaphore();
  UnixSemaphore(const UnixSemaphore &) = delete;
  UnixSemaphore &operator=(const UnixSemaphore &) = delete;
  void open(std::string name) override;
  void open() override;

  void post() override;
  void wait() override;
  void close() override;
  ~UnixSemaphore() override;

private:
  sem_t unnamed;
  sem_t *semaphore = nullptr;
};

#endif /* UNIXSEMAPHORE_H_ */
