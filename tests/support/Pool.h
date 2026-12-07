#pragma once

#include <condition_variable>
#include <mutex>
#include <queue>
#include <thread>
#include <vector>

class Task {
public:
  int taskNum;

  unsigned virtual run(int coreNum) {
    (void)coreNum;
    return 0;
  }

  Task(int taskNum) : taskNum(taskNum) {}
  virtual ~Task() {}
};

class TaskPool {
public:
  TaskPool();
  explicit TaskPool(int maxTasksCount);
  virtual ~TaskPool();

  void initialize();
  // Zero waits for the queue to drain. A positive limit permits a later join.
  bool stopAllTasks(int maxPollSecs = 0);
  // Successful submission transfers the task to the worker or caller of fetchWork.
  bool addTask(Task *task);
  bool fetchWork(Task **task);

private:
  void startWorkers(bool draining);
  const size_t capacity;
  std::mutex mutex;
  std::mutex lifecycle;
  std::condition_variable work, space, finished;
  std::queue<Task *> queue;
  std::vector<std::thread> workers;
  size_t runningWorkers = 0;
  bool started = false;
  bool stopping = false;
};
