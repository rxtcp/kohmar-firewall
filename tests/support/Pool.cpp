#include "Pool.h"
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <memory>

namespace {
thread_local TaskPool *workerPool = nullptr;
}

TaskPool::TaskPool() : TaskPool(2) {}
TaskPool::TaskPool(int count) : capacity(static_cast<std::size_t>(std::max(1, count))) {}

void TaskPool::initialize() {
  startWorkers(false);
}

void TaskPool::startWorkers(bool draining) {
  std::lock_guard<std::mutex> owner(lifecycle);
  std::unique_lock<std::mutex> guard(mutex);
  if (started || (draining ? queue.empty() : stopping))
    return;
  workers.reserve(capacity);
  try {
    for (size_t i = 0; i < capacity; ++i) {
      workers.emplace_back([this, i] {
        workerPool = this;
        while (auto task = fetchWork()) {
            try {
                task->run(static_cast<int>(i));
            } catch (...) {
                std::fprintf(stderr, "Task %d failed\n", task->taskNum);
            }
        }
        {
          std::lock_guard<std::mutex> lock(mutex);
          --runningWorkers;
        }
        finished.notify_all();
      });
      ++runningWorkers;
    }
    started = true;
  } catch (...) {
    stopping = true;
    guard.unlock();
    work.notify_all();
    space.notify_all();
    for (auto &worker : workers)
      worker.join();
    workers.clear();
    throw;
  }
}

TaskPool::~TaskPool() {
  if (started)
    stopAllTasks();
}

bool TaskPool::stopAllTasks(std::chrono::seconds waitLimit) {
    {
        std::lock_guard<std::mutex> guard(mutex);
        stopping = true;
    }
    work.notify_all();
    space.notify_all();
    if (workerPool == this)
        return false;
    try {
        startWorkers(true);
    } catch (...) {
        return false;
    }

    std::unique_lock<std::mutex> guard(mutex);
    const auto drained = [this] { return runningWorkers == 0; };
    if (waitLimit > std::chrono::seconds::zero()) {
        if (!finished.wait_for(guard, waitLimit, drained))
            return false;
    } else {
        finished.wait(guard, drained);
    }
    guard.unlock();

    std::lock_guard<std::mutex> owner(lifecycle);
    for (auto &worker : workers)
        worker.join();
    workers.clear();
    return true;
}

bool TaskPool::addTask(std::unique_ptr<Task> &task) {
    if (!task)
        return false;
    std::unique_lock<std::mutex> guard(mutex);
    if ((!started || workerPool == this) && queue.size() >= capacity)
        return false;
    space.wait(guard, [this] { return stopping || queue.size() < capacity; });
    if (stopping)
        return false;
    queue.push(std::move(task));
    work.notify_one();
    return true;
}

std::unique_ptr<Task> TaskPool::fetchWork() {
    std::unique_lock<std::mutex> guard(mutex);
    if (!started && queue.empty())
        return {};
    work.wait(guard, [this] { return stopping || !queue.empty(); });
    if (queue.empty())
        return {};
    auto task = std::move(queue.front());
    queue.pop();
    space.notify_one();
    return task;
}
