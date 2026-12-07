#include "StdThread.h"

#include <QString>
StdThread::StdThread() = default;

StdThread::~StdThread() {
  terminate();
  wait();
}

void StdThread::start(std::function<void()> work) {
  if (worker.joinable())
    return;
  is_stopped = false;
  try {
    worker = std::thread([this, work = std::move(work)] {
      try {
        work();
      } catch (const std::exception &error) {
        emit workerFailed(QString::fromLocal8Bit(error.what()));
      } catch (...) {
        emit workerFailed(QStringLiteral("Unknown worker error"));
      }
    });
  } catch (...) {
    is_stopped = true;
    throw;
  }
}

void StdThread::wait() {
  if (worker.joinable() && worker.get_id() != std::this_thread::get_id())
    worker.join();
}
