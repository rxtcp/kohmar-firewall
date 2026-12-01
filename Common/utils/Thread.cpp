#include "Thread.h"

Thread::~Thread() {
  delete systemThread;
}
