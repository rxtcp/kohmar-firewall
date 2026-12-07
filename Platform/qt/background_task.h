#ifndef ADS_BACKGROUND_TASK_H
#define ADS_BACKGROUND_TASK_H

#include <QEventLoop>
#include <QPointer>
#include <QThread>
#include <future>
#include <memory>
#include <optional>
#include <type_traits>
#include <utility>

// Work must use value snapshots or data owned by the caller until it returns.
template <class Work> auto runResponsive(Work &&work) {
  std::packaged_task<std::invoke_result_t<Work>()> task(std::forward<Work>(work));
  auto result = task.get_future();
  QEventLoop loop;
  std::unique_ptr<QThread> thread(QThread::create([&task] { task(); }));
  QObject::connect(thread.get(), &QThread::finished, &loop, &QEventLoop::quit, Qt::QueuedConnection);
  thread->start();
  loop.exec(QEventLoop::ExcludeUserInputEvents);
  thread->wait();
  return result.get();
}

class BackgroundTask {
public:
  ~BackgroundTask() { wait(); }
  bool running() const { return bool(thread); }

  void wait() {
    if (thread)
      thread->wait();
  }

  template <class Work, class Complete>
  static void startDetached(QObject *context, Work &&work, Complete &&complete) {
    auto task = std::make_shared<BackgroundTask>();
    auto *receiver = new QObject;
    task->start(receiver, std::forward<Work>(work),
                [receiver, task, target = QPointer<QObject>(context),
                 complete = std::forward<Complete>(complete)](auto result) {
                  receiver->deleteLater();
                  if (target)
                    complete(std::move(result));
                });
  }

  template <class Work, class Complete> void start(QObject *context, Work &&work, Complete &&complete) {
    using Result = std::invoke_result_t<Work>;
    Q_ASSERT(!running());
    auto task = std::make_shared<std::packaged_task<Result()>>(std::forward<Work>(work));
    auto future = std::make_shared<std::future<Result>>(task->get_future());
    thread.reset(QThread::create([task] { (*task)(); }));
    QObject::connect(
        thread.get(), &QThread::finished, context,
        [this, future, complete = std::forward<Complete>(complete)]() mutable {
          auto ended = std::move(thread);
          ended->wait();
          std::optional<Result> result;
          try {
            result.emplace(future->get());
          } catch (const std::exception &error) {
            qWarning("Background operation failed: %s", error.what());
          }
          complete(std::move(result));
        },
        Qt::QueuedConnection);
    thread->start();
  }

private:
  std::unique_ptr<QThread> thread;
};

#endif
