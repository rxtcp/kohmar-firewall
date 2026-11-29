#include "Common/utils/DaemonService.h"
#include "Common/utils/PlatformFactory.h"
#include "Common/utils/PrintfLogger.h"

#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <unistd.h>
#include <sys/resource.h>
#include <ucontext.h>

namespace {
constexpr int fixturePid = 431;
bool realFork = false;
std::string setupScenario;
bool closingInherited = false;
int forkCalls = 0;
int duplicateCalls = 0;
int waitCalls = 0;
bool workerWait = false;

int startHealthyWorker() {
    std::puts("start callback");
    return 0;
}


int startWorker() {
    std::puts("start callback");
    return 1;
}

int startWorkerWithOneRestart() {
    if (std::ifstream("worker.started").good()) {
        std::puts("replacement worker started");
        return 1;
    }
    {
        std::ofstream started("worker.started");
        started << getpid() << '\n';
    }
    std::puts("first worker requests restart");
    std::exit(DaemonService::CHILD_NEED_RESTART);
}

int stopWorker() {
    std::puts("stop callback");
    return 0;
}

int reloadWorker() {
    std::puts("reload callback");
    return 0;
}
}

extern "C" {
int __real_open(const char *, int, ...);
pid_t __real_fork();
int __real_getrlimit(int, rlimit *);
pid_t __real_setsid();
int __real_sigaction(int, const struct sigaction *, struct sigaction *);
int __real_chdir(const char *);
int __real_close(int);
int __real_dup(int);
int __real_sigwait(const sigset_t *, int *);

int __wrap_getrlimit(int resource, rlimit *limit) {
    if (setupScenario.empty())
        return __real_getrlimit(resource, limit);
    if (setupScenario == "limits")
        return -1;
    limit->rlim_cur = 3;
    limit->rlim_max = 3;
    return 0;
}

pid_t __wrap_setsid() {
    return setupScenario.empty() ? __real_setsid() : setupScenario == "session" ? -1 : 1;
}

int __wrap_sigaction(int signal, const struct sigaction *action, struct sigaction *previous) {
    if (setupScenario.empty())
        return __real_sigaction(signal, action, previous);
    return setupScenario == "signals" ? -1 : 0;
}

int __wrap_chdir(const char *path) {
    if (setupScenario.empty())
        return __real_chdir(path);
    if (setupScenario == "directory")
        return -1;
    closingInherited = true;
    return 0;
}

int __wrap_close(int fd) {
    if (closingInherited && fd >= 0 && fd <= 2) {
        std::printf("close inherited %d\n", fd);
        return 0;
    }
    return __real_close(fd);
}

int __wrap_dup(int fd) {
    if (setupScenario.empty())
        return __real_dup(fd);
    ++duplicateCalls;
    if ((duplicateCalls == 1 && setupScenario == "first-dup")
        || (duplicateCalls == 2 && setupScenario == "second-dup"))
        return -1;
    return duplicateCalls;
}

int __wrap_sigwait(const sigset_t *set, int *signal) {
    if (!workerWait)
        return __real_sigwait(set, signal);
    *signal = waitCalls++ == 0 ? SIGUSR1 : SIGTERM;
    return 0;
}


int __wrap_open(const char *name, int flags, ...) {
    if (!setupScenario.empty() && std::strcmp(name, "/dev/null") == 0) {
        closingInherited = false;
        return setupScenario == "null" ? -1 : 0;
    }
    if (std::strcmp(name, "/var/run/kohmar-test.pid") == 0)
        name = "daemon.pid";
    else if (std::strcmp(name, "/var/run/kohmar-test_worker.pid") == 0)
        name = "worker.pid";

    if (!(flags & O_CREAT))
        return __real_open(name, flags);
    va_list arguments;
    va_start(arguments, flags);
    const auto mode = va_arg(arguments, mode_t);
    va_end(arguments);
    return __real_open(name, flags, mode);
}

int __wrap_kill(pid_t pid, int signal) {
    std::printf("signal %d to %d\n", signal, pid);
    return pid == fixturePid || pid == getpid() ? 0 : -1;
}

pid_t __wrap_fork() {
    if (realFork)
        return __real_fork();
    if (!setupScenario.empty()) {
        std::printf("fork %d\n", ++forkCalls);
        if (forkCalls == 2 && setupScenario == "second-fork") {
            errno = EAGAIN;
            return -1;
        }
        if ((forkCalls == 1 && setupScenario == "first-parent")
            || (forkCalls == 2 && setupScenario == "second-parent"))
            return fixturePid;
        return 0;
    }
    errno = EAGAIN;
    return -1;
}
}

int main(int argc, char **argv) {
    if (argc != 2)
        return 100;

    DaemonService service;
    PrintfLogger logger;
    service.setName("kohmar-test");
    service.setLogger(&logger);
    DaemonService::sysLogger = &logger;
    DaemonService::startFunc = startWorker;
    DaemonService::stopFunc = stopWorker;
    DaemonService::rereadCfgFun = reloadWorker;

    const std::string operation(argv[1]);
    if (operation == "reload") {
        DaemonService::signal_handler(SIGUSR1, nullptr, nullptr);
    } else if (operation == "terminate") {
        DaemonService::signal_handler(SIGTERM, nullptr, nullptr);
    } else if (operation == "worker-fails") {
        return service.workProc();
    } else if (operation == "fork-fails") {
        try {
            service.setup();
        } catch (const ServiceException &error) {
            std::puts(error.what());
            return 0;
        }
        return 1;
    } else if (operation.rfind("setup-", 0) == 0) {
        setupScenario = operation.substr(6);
        try {
            service.setup();
            std::puts("setup complete");
        } catch (const ServiceException &error) {
            std::puts(error.what());
            return 1;
        }
    } else if (operation == "worker-waits" || operation == "worker-waits-without-reload") {
        DaemonService::startFunc = startHealthyWorker;
        if (operation == "worker-waits-without-reload")
            DaemonService::rereadCfgFun = nullptr;
        workerWait = true;
        return service.workProc();
    } else if (operation == "fatal-handler") {
        ucontext_t context{};
        if (getcontext(&context) != 0)
            return 102;
        DaemonService::signal_handler(SIGFPE, nullptr, &context);
    } else if (operation == "terminate-without-callback") {
        DaemonService::stopFunc = nullptr;
        DaemonService::signal_handler(SIGTERM, nullptr, nullptr);
    } else if (operation == "pid-locks") {
        auto &platform = *PlatformFactory::getInstance();
        std::cout << platform.checkRunningAndSavePID("kohmar-test") << '\n';
        std::cout << platform.checkRunningAndSavePID("kohmar-test_worker", fixturePid) << '\n';
    } else if (operation == "missing-pids") {
        for (auto action : {&DaemonService::stop, &DaemonService::stopWorker,
                            &DaemonService::sendUserSignalToWorker}) {
            try {
                (service.*action)();
                return 1;
            } catch (const ServiceException &error) {
                std::puts(error.what());
            }
        }
    } else if (operation == "monitor") {
        realFork = true;
        service.startWithMonitoring(startWorkerWithOneRestart, stopWorker, reloadWorker);
    } else if (operation == "pid-files") {
        PlatformFactory &platform = *PlatformFactory::getInstance();
        if (platform.findPID(service.getName()) != -1
            || platform.checkRunningAndSavePID(service.getName())
            || platform.findPID(service.getName()) != getpid()
            || platform.checkRunningAndSavePID("kohmar-test_worker", fixturePid)
            || platform.findPID("kohmar-test_worker") != fixturePid)
            return 1;
        service.sendUserSignalToWorker();
        service.stopWorker();
        service.stop();
    } else {
        return 101;
    }
}
