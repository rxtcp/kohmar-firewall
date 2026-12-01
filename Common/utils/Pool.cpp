#include "Pool.h"
#include <algorithm>
#include <memory>

TaskPool::TaskPool() : TaskPool(2) {}
TaskPool::TaskPool(int count) : capacity(std::max(1, count)) {}

void TaskPool::initialize() {
  std::lock_guard<std::mutex> owner(lifecycle);
  if (stopping || !workers.empty()) return;
  for (size_t i = 0; i < capacity; ++i) {
    workers.emplace_back([this, i] {
      Task *next;
      while (fetchWork(&next)) {
        std::unique_ptr<Task> task(next);
        task->run(static_cast<int>(i));
      }
    });
  }
}

TaskPool::~TaskPool() {
  stopAllTasks();
  while (!queue.empty()) {
    delete queue.front();
    queue.pop();
  }
}

void TaskPool::stopAllTasks(int) {
  std::lock_guard<std::mutex> owner(lifecycle);
  {
    std::lock_guard<std::mutex> guard(mutex);
    stopping = true;
  }
  work.notify_all();
  space.notify_all();
  for (auto &worker : workers) worker.join();
  workers.clear();
}

bool TaskPool::addTask(Task *task) {
  if (!task) return false;
  std::unique_lock<std::mutex> guard(mutex);
  space.wait(guard, [this] { return stopping || queue.size() < capacity; });
  if (stopping) return false;
  queue.push(task);
  work.notify_one();
  return true;
}

bool TaskPool::fetchWork(Task **task) {
  if (!task) return false;
  std::unique_lock<std::mutex> guard(mutex);
  work.wait(guard, [this] { return stopping || !queue.empty(); });
  if (queue.empty()) return false;
  *task = queue.front();
  queue.pop();
  space.notify_one();
  return true;
}
