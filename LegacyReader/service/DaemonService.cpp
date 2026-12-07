#include "DaemonService.h"
#include "service_pid_files.h"

#include <cerrno>
#include <chrono>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

namespace {
sigset_t controlSignals(bool includeChild) {
  sigset_t signals;
  sigemptyset(&signals);
  sigaddset(&signals, SIGINT);
  sigaddset(&signals, SIGQUIT);
  sigaddset(&signals, SIGTERM);
  sigaddset(&signals, SIGUSR1);
  if (includeChild)
    sigaddset(&signals, SIGCHLD);
  return signals;
}

class BlockSignals {
public:
  explicit BlockSignals(const sigset_t &signals) {
    const int error = pthread_sigmask(SIG_BLOCK, &signals, &previous);
    if (error)
      throw ServiceException("Cannot block daemon signals: " + std::string(strerror(error)));
  }
  ~BlockSignals() { pthread_sigmask(SIG_SETMASK, &previous, nullptr); }
private:
  sigset_t previous{};
};

pid_t waitForChild(pid_t child, int &status, int flags) {
  pid_t result;
  do {
    result = waitpid(child, &status, flags);
  } while (result < 0 && errno == EINTR);
  return result;
}

void closeInheritedDescriptors(int keep) {
#ifdef SYS_close_range
  if ((keep <= 3 || syscall(SYS_close_range, 3u, unsigned(keep - 1), 0u) == 0) &&
      syscall(SYS_close_range, unsigned(keep + 1), UINT_MAX, 0u) == 0)
    return;
#endif
  struct rlimit limits{};
  if (getrlimit(RLIMIT_NOFILE, &limits) < 0)
    throw ServiceException("Cannot read the file descriptor limit");
  const auto upper = limits.rlim_max == RLIM_INFINITY ? 65536 : limits.rlim_max;
  for (rlim_t fd = 3; fd < upper; ++fd)
    if (fd != static_cast<rlim_t>(keep))
      close(fd);
}
}

void DaemonService::log(const std::string &message) {
  if (logger)
    logger->log(message);
}

void DaemonService::notifyStartup(bool started) {
  if (startupFd < 0)
    return;
  const char result = started ? 1 : 0;
  ssize_t written;
  do {
    written = write(startupFd, &result, sizeof(result));
  } while (written < 0 && errno == EINTR);
  close(startupFd);
  startupFd = -1;
}

void DaemonService::setup() {
  int ready[2];
  if (pipe2(ready, O_CLOEXEC) < 0)
    throw ServiceException("Cannot create daemon startup pipe");
  if (ready[1] <= STDERR_FILENO) {
    const int fd = fcntl(ready[1], F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
    close(ready[1]);
    if (fd < 0) {
      close(ready[0]);
      throw ServiceException("Cannot reserve daemon startup descriptor");
    }
    ready[1] = fd;
  }
  std::fflush(nullptr);
  const pid_t child = fork();
  if (child < 0) {
    close(ready[0]);
    close(ready[1]);
    throw ServiceException("Cannot fork daemon");
  }
  if (child > 0) {
    close(ready[1]);
    char started = 0;
    ssize_t size;
    do {
      size = read(ready[0], &started, sizeof(started));
    } while (size < 0 && errno == EINTR);
    close(ready[0]);
    int status;
    if (waitForChild(child, status, 0) != child || size != sizeof(started) || !started)
      throw ServiceException("Daemon did not start");
    std::_Exit(EXIT_SUCCESS);
  }

  close(ready[0]);
  startupFd = ready[1];
  try {
    if (setsid() < 0)
      throw ServiceException("Cannot create daemon session");
    const pid_t detached = fork();
    if (detached < 0)
      throw ServiceException("Cannot detach daemon");
    if (detached > 0)
      std::_Exit(EXIT_SUCCESS);
    if (chdir("/") < 0)
      throw ServiceException("Cannot switch daemon to /");
    closeInheritedDescriptors(startupFd);
    const int null = open("/dev/null", O_RDWR);
    if (null < 0)
      throw ServiceException("Cannot open /dev/null");
    bool redirected = true;
    for (int stream = STDIN_FILENO; stream <= STDERR_FILENO; ++stream)
      if (dup2(null, stream) < 0)
        redirected = false;
    if (null > STDERR_FILENO)
      close(null);
    if (!redirected)
      throw ServiceException("Cannot redirect daemon standard streams");
    if (ServicePidFiles::instance().checkRunningAndSavePID(getName()))
      throw ServiceException("Daemon is already running");
    ownsMonitorPid = true;
  } catch (...) {
    notifyStartup(false);
    throw;
  }
}

void DaemonService::stop() { ServicePidFiles::instance().signalProcess(getName(), SIGTERM); }

void DaemonService::stopWorker() {
  ServicePidFiles::instance().signalProcess(getName() + "_worker", SIGTERM);
}

void DaemonService::sendUserSignalToWorker() {
  ServicePidFiles::instance().signalProcess(getName() + "_worker", SIGUSR1);
}

DaemonService::~DaemonService() {
  notifyStartup(false);
  if (ownsMonitorPid)
    ServicePidFiles::instance().releasePID(getName());
}

int DaemonService::runWorker(const Work &startWork, const Work &stopWork, const Work &reloadConfig) {
  auto &pidFiles = ServicePidFiles::instance();
  pidFiles.releasePID(getName());
  const auto workerName = getName() + "_worker";
  int result = EXIT_FAILURE;
  try {
    if (pidFiles.checkRunningAndSavePID(workerName))
      throw ServiceException("Worker is already running");
    if (reloadConfig && reloadConfig() != 0)
      throw ServiceException("Cannot read the daemon worker configuration");
    if (!startWork || startWork() != 0)
      throw ServiceException("Cannot start daemon worker");
    notifyStartup(true);
    const auto signals = controlSignals(false);
    for (;;) {
      int signal = 0;
      const int error = sigwait(&signals, &signal);
      if (error != 0) {
        log("Cannot wait for worker signals: " + std::string(strerror(error)));
        break;
      }
      if (signal == SIGUSR1) {
        if (reloadConfig && reloadConfig() != 0)
          log("Could not reload the daemon configuration");
        continue;
      }
      result = EXIT_SUCCESS;
      break;
    }
    if (stopWork && stopWork() != 0)
      result = EXIT_FAILURE;
  } catch (const std::exception &error) {
    log(error.what());
  }
  pidFiles.releasePID(workerName);
  notifyStartup(false);
  return result;
}

int DaemonService::startWithMonitoring(const Work &startWork, const Work &stopWork,
                                       const Work &reloadConfig) {
  const auto signals = controlSignals(true);
  const BlockSignals blocked(signals);
  const pid_t monitor = getpid();
  unsigned rapidCrashes = 0;
  using Clock = std::chrono::steady_clock;
  for (;;) {
    const auto started = Clock::now();
    const pid_t child = fork();
    if (child < 0) {
      log("Cannot fork daemon worker: " + std::string(strerror(errno)));
      notifyStartup(false);
      return EXIT_FAILURE;
    }
    if (child == 0) {
      if (prctl(PR_SET_PDEATHSIG, SIGTERM) < 0 || getppid() != monitor) {
        notifyStartup(false);
        std::_Exit(EXIT_FAILURE);
      }
      std::_Exit(runWorker(startWork, stopWork, reloadConfig));
    }
    if (startupFd >= 0) {
      close(startupFd);
      startupFd = -1;
    }

    int status;
    for (;;) {
      siginfo_t info{};
      const int signal = sigwaitinfo(&signals, &info);
      if (signal < 0 && errno == EINTR)
        continue;
      if (signal == SIGCHLD) {
        const auto exited = waitForChild(child, status, WNOHANG);
        if (!exited)
          continue;
        if (exited < 0)
          return EXIT_FAILURE;
        break;
      }
      if (signal == SIGUSR1) {
        if (kill(child, SIGUSR1) < 0 && errno != ESRCH)
          log("Could not request a configuration reload");
        continue;
      }
      if (kill(child, SIGTERM) < 0 && errno != ESRCH)
        return EXIT_FAILURE;
      if (waitForChild(child, status, 0) != child || signal < 0)
        return EXIT_FAILURE;
      return WIFEXITED(status) ? WEXITSTATUS(status) : EXIT_FAILURE;
    }

    if (!WIFSIGNALED(status))
      return WIFEXITED(status) ? WEXITSTATUS(status) : EXIT_FAILURE;
    rapidCrashes = Clock::now() - started < std::chrono::seconds(10) ? rapidCrashes + 1 : 1;
    if (rapidCrashes >= 5) {
      log("Daemon worker crashed repeatedly; stopping");
      return EXIT_FAILURE;
    }
    log("Daemon worker terminated by signal " + std::to_string(WTERMSIG(status)) + "; restarting");
    const timespec pause{0, 100000000L << (rapidCrashes - 1)};
    const int signal = sigtimedwait(&signals, nullptr, &pause);
    if (signal == SIGINT || signal == SIGQUIT || signal == SIGTERM)
      return EXIT_SUCCESS;
  }
}
