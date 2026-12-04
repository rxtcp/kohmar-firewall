#include "Common/utils/DaemonService.h"
#include "Common/utils/PlatformFactory.h"
#include "Common/utils/PrintfLogger.h"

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

int __wrap_open(const char *path, int flags, ...) {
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
    if (operation == "no-fork") {
        errno = EAGAIN;
        return -1;
    }
    return __real_fork();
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

    auto &platform = *PlatformFactory::getInstance();
    try {
        if (operation == "stop") {
            service.stopWorker();
        } else if (operation == "reload") {
            service.sendUserSignalToWorker();
        } else if (operation == "empty-pid") {
            const auto before = descriptors();
            for (int i = 0; i < 50; ++i)
                if (platform.findPID("kohmar-test_worker") != -1)
                    return 1;
            return descriptors() == before ? 0 : 1;
        } else if (operation == "failed-pid-write") {
            const auto before = descriptors();
            try {
                platform.checkRunningAndSavePID("kohmar-test");
            } catch (const ServiceException &) {
                return descriptors() == before ? 0 : 1;
            }
            return 1;
        } else if (operation == "no-fork" || operation == "restart" || operation == "monitor" ||
                   operation == "crash-loop") {
            return service.startWithMonitoring(startWorker, stopWorker, reloadWorker);
        } else if (operation == "daemon" || operation == "failed-start") {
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
