#include "LegacyReader/service/DaemonService.h"
#include "LegacyReader/service/service_pid_files.h"
#include "Platform/logging/PrintfLogger.h"

#include <cerrno>
#include <csignal>
#include <cstdarg>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sys/resource.h>
#include <unistd.h>

namespace {
std::string directory;
std::string operation;
bool started = false;
int daemonForks = 0;

void record(const std::string &name) {
    std::ofstream(directory + '/' + name) << getpid() << '\n';
}

int startWorker() {
    if (operation == "failed-start")
        return 1;
    if (operation == "restart" && !std::filesystem::exists(directory + "/previous-worker")) {
        record("previous-worker");
        std::ofstream(directory + "/settings") << 98 << '\n';
        raise(SIGABRT);
    }
    if (operation == "crash-loop") {
        std::ofstream(directory + "/crashes", std::ios::app) << getpid() << '\n';
        raise(SIGABRT);
    }
    started = true;
    record("worker-started");
    return 0;
}

int stopWorker() {
    record("worker-stopped");
    return 0;
}

int reloadWorker() {
    if (operation == "bad-worker-config")
        return 1;
    if (started) {
        record("worker-reloaded");
    } else if (operation == "restart") {
        int setting = 0;
        std::ifstream(directory + "/settings") >> setting;
        std::ofstream(directory + "/worker-config") << setting << '\n';
    }
    return 0;
}

size_t descriptors() {
    return std::distance(std::filesystem::directory_iterator("/proc/self/fd"),
                         std::filesystem::directory_iterator());
}
}

extern "C" {
int __real_open(const char *, int, ...);
pid_t __real_fork();
int __real_ftruncate(int, off_t);
int __real_pipe2(int *, int);
pid_t __real_setsid();

int __wrap_open(const char *path, int flags, ...) {
    if (operation == "no-null" && std::strcmp(path, "/dev/null") == 0) {
        errno = EACCES;
        return -1;
    }
    std::string redirected;
    if (std::strcmp(path, "/var/run/kohmar-test.pid") == 0)
        redirected = directory + "/daemon.pid";
    else if (std::strcmp(path, "/var/run/kohmar-test_worker.pid") == 0)
        redirected = directory + "/worker.pid";
    if (!redirected.empty())
        path = redirected.c_str();
    if (!(flags & O_CREAT))
        return __real_open(path, flags);
    va_list arguments;
    va_start(arguments, flags);
    const auto mode = va_arg(arguments, mode_t);
    va_end(arguments);
    return __real_open(path, flags, mode);
}

pid_t __wrap_fork() {
    if (operation == "no-fork" || operation == "no-launch" ||
        (operation == "no-detach" && ++daemonForks == 2)) {
        errno = EAGAIN;
        return -1;
    }
    return __real_fork();
}

int __wrap_pipe2(int *fds, int flags) {
    if (operation == "no-pipe") {
        errno = EMFILE;
        return -1;
    }
    return __real_pipe2(fds, flags);
}

pid_t __wrap_setsid() {
    if (operation == "no-session") {
        errno = EPERM;
        return -1;
    }
    return __real_setsid();
}

int __wrap_ftruncate(int fd, off_t size) {
    if (operation == "failed-pid-write") {
        errno = EIO;
        return -1;
    }
    return __real_ftruncate(fd, size);
}
}

int main(int argc, char **argv) {
    if (argc != 2)
        return 2;
    directory = std::filesystem::current_path();
    operation = argv[1];
    DaemonService service;
    PrintfLogger logger;
    service.setName("kohmar-test");
    service.setLogger(&logger);
    const rlimit noCore{0, 0};
    setrlimit(RLIMIT_CORE, &noCore);

    auto &pidFiles = ServicePidFiles::instance();
    try {
        if (operation == "stop") {
            service.stopWorker();
        } else if (operation == "reload") {
            service.sendUserSignalToWorker();
        } else if (operation == "publish-pid") {
            return pidFiles.checkRunningAndSavePID("kohmar-test_worker") ? 1 : 0;
        } else if (operation == "empty-pid") {
            const auto before = descriptors();
            for (int i = 0; i < 50; ++i)
                if (pidFiles.findPID("kohmar-test_worker") != -1)
                    return 1;
            return descriptors() == before ? 0 : 1;
        } else if (operation == "failed-pid-write") {
            const auto before = descriptors();
            try {
                pidFiles.checkRunningAndSavePID("kohmar-test");
            } catch (const ServiceException &) {
                return descriptors() == before ? 0 : 1;
            }
            return 1;
        } else if (operation == "no-fork" || operation == "restart" || operation == "monitor" ||
                   operation == "crash-loop" || operation == "no-start-handler" ||
                   operation == "bad-worker-config") {
            return service.startWithMonitoring(operation == "no-start-handler" ? nullptr : startWorker,
                                               stopWorker, reloadWorker);
        } else if (operation == "daemon" || operation == "failed-start" || operation == "no-pipe" ||
                   operation == "no-launch" || operation == "no-detach" || operation == "no-session" ||
                   operation == "no-null") {
            service.setup();
            return service.startWithMonitoring(startWorker, stopWorker, reloadWorker);
        } else {
            return 2;
        }
    } catch (const ServiceException &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
