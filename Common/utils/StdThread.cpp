#include "StdThread.h"

StdThread::StdThread() = default;

StdThread::~StdThread() {
  terminate();
  wait();
}

void StdThread::start() {
  if (worker.joinable())
    return;
  is_stopped = false;
  try {
    worker = std::thread([this] { run(); });
  } catch (...) {
    is_stopped = true;
    throw;
  }
}

void StdThread::wait() {
  if (worker.joinable() && worker.get_id() != std::this_thread::get_id())
    worker.join();
}
