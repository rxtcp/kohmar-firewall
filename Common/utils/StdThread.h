#ifndef STDTHREAD_H
#define STDTHREAD_H

#include <QObject>
#include <atomic>
#include <thread>

/*
 * A QT-friendly wrapper for std::thread
 */
class StdThread : public QObject {
  Q_OBJECT
public:
  StdThread();
  virtual ~StdThread();

  // Start and join are called by the owner. Stop is cooperative.
  void start();
  void wait();
  void terminate() { is_stopped = true; }

protected:
  virtual void run() = 0;
  std::atomic<bool> is_stopped{true};

private:
  std::thread worker;
};

#endif // STDTHREAD_H
