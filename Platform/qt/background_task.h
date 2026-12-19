#ifndef ADS_BACKGROUND_TASK_H
#define ADS_BACKGROUND_TASK_H

#include <QEventLoop>
#include <QPointer>
#include <QSocketNotifier>
#include <QThread>
#include <cerrno>
#include <cstring>
#include <functional>
#include <future>
#include <memory>
#include <optional>
#include <system_error>
#include <thread>
#include <type_traits>
#include <sys/eventfd.h>
#include <unistd.h>
#include <utility>

// Keep Qt objects on their owner thread. The eventfd wakes the event loop;
// join publishes the result and waits for thread-local cleanup.
class BackgroundWorker {
public:
  template <class Work> void start(Work work, std::function<void()> finished) {
    Q_ASSERT(!worker.joinable() && !completion);
    if (!ready) {
      ready.emplace();
      QObject::connect(&*ready, &QSocketNotifier::activated, &*ready, [this] {
        eventfd_t count;
        while (eventfd_read(ready->socket(), &count) < 0) {
          if (errno == EAGAIN)
            return;
          if (errno != EINTR)
            qFatal("Cannot read background completion: %s", std::strerror(errno));
        }
        auto notify = std::exchange(completion, {});
        notify();
      });
    }
    worker = std::jthread([fd = ready->socket(), work = std::move(work)]() mutable {
      work();
      while (eventfd_write(fd, 1) < 0)
        if (errno != EINTR)
          qFatal("Cannot signal background completion: %s", std::strerror(errno));
    });
    completion = std::move(finished);
  }

  void wait() {
    if (worker.joinable())
      worker.join();
  }

  bool running() const { return bool(completion); }

private:
  class Notification final : public QSocketNotifier {
    static int openDescriptor() {
      const auto fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
      if (fd < 0)
        throw std::system_error(errno, std::generic_category(), "Cannot create background eventfd");
      return fd;
    }

  public:
    Notification() : QSocketNotifier(openDescriptor(), QSocketNotifier::Read) {}
    ~Notification() override {
      setEnabled(false);
      ::close(socket());
    }
  };

  std::optional<Notification> ready;
  std::function<void()> completion;
  std::jthread worker;
};

// Work must use value snapshots or data owned by the caller until it returns.
template <class Work> auto runResponsive(Work &&work) {
  std::packaged_task<std::invoke_result_t<Work>()> task(std::forward<Work>(work));
  auto result = task.get_future();
  QEventLoop loop;
  BackgroundWorker worker;
  worker.start(std::move(task), [&loop] { loop.quit(); });
  loop.exec(QEventLoop::ExcludeUserInputEvents);
  worker.wait();
  return result.get();
}

class BackgroundTask {
public:
  bool running() const { return worker.running(); }
  void wait() { worker.wait(); }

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
    std::packaged_task<Result()> task(std::forward<Work>(work));
    auto future = std::make_shared<std::future<Result>>(task.get_future());
    worker.start(std::move(task), [this, target = QPointer<QObject>(context), future,
                                   complete = std::forward<Complete>(complete)]() mutable {
      worker.wait();
      if (!target)
        return;
      std::optional<Result> result;
      try {
        result.emplace(future->get());
      } catch (const std::exception &error) {
        qWarning("Background operation failed: %s", error.what());
      }
      complete(std::move(result));
    });
  }

private:
  BackgroundWorker worker;
};

#endif
