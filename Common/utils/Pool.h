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
  void stopAllTasks(int maxPollSecs = 0);
  // Successful submission transfers the task to the worker or caller of fetchWork.
  bool addTask(Task *task);
  bool fetchWork(Task **task);

private:
  const size_t capacity;
  std::mutex mutex;
  std::mutex lifecycle;
  std::condition_variable work, space;
  std::queue<Task *> queue;
  std::vector<std::thread> workers;
  bool stopping = false;
};
