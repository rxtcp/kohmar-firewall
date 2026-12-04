#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <spawn.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

namespace {
constexpr int setupDescriptor = 431;
const char *lastTool = nullptr;
bool enabled(const char *name) { return std::getenv(name) != nullptr; }
bool interruptedWait = false;
bool interruptedWrite = false;
}

extern "C" {
int __real_open(const char *, int, ...);
ssize_t __real_write(int, const void *, size_t);
int __real_close(int);
int __real_access(const char *, int);

int __wrap_access(const char *path, int mode) {
    if (std::strcmp(path, "/test/module/ads_netfilter.ko"))
        return __real_access(path, mode);
    if (enabled("DRVCTL_NO_MODULE")) {
        errno = ENOENT;
        return -1;
    }
    return 0;
}

int __wrap_posix_spawnp(pid_t *child, const char *tool, const posix_spawn_file_actions_t *,
                        const posix_spawnattr_t *, char *const argv[], char *const []) {
    std::printf("operation system %s", tool);
    for (int i = 1; argv[i]; ++i)
        std::printf(" %s", argv[i]);
    std::puts("");
    lastTool = tool;
    if (enabled("DRVCTL_SPAWN_FAIL") && !std::strcmp(tool, "insmod"))
        return ENOENT;
    *child = 431;
    return 0;
}
pid_t __wrap_waitpid(pid_t child, int *status, int) {
    if (enabled("DRVCTL_WAIT_INTERRUPTED") && !interruptedWait) {
        interruptedWait = true;
        errno = EINTR;
        return -1;
    }
    if (enabled("DRVCTL_WAIT_FAIL")) {
        errno = ECHILD;
        return -1;
    }
    if (enabled("DRVCTL_TOOL_TERMINATED") && !std::strcmp(lastTool, "insmod")) {
        *status = SIGTERM;
        return child;
    }
    const bool fail = enabled("DRVCTL_SYSTEM_FAIL") ||
                      (enabled("DRVCTL_INSMOD_FAIL") && !std::strcmp(lastTool, "insmod")) ||
                      (enabled("DRVCTL_POLICY_FAIL") && !std::strcmp(lastTool, "ADS"));
    *status = fail ? (1 << 8) : 0;
    return child;
}

int __real_lstat(const char *, struct stat *);
int __wrap_lstat(const char *path, struct stat *info) {
    const bool setup = std::strcmp(path, "/dev/ads_drv_setup") == 0;
    if (!setup && std::strcmp(path, "/dev/ads_sniff_mmap")) return __real_lstat(path, info);
    const char *entry = std::getenv(setup ? "DRVCTL_EXISTING" : "DRVCTL_CAPTURE_EXISTING");
    *info = {};
    if (!entry) { errno = ENOENT; return -1; }
    info->st_mode = std::strcmp(entry, "file") ? S_IFCHR : S_IFREG;
    info->st_rdev = makedev(std::strcmp(entry, "foreign") == 0 ? 99 : setup ? 243 : 241, 0);
    return 0;
}

int __wrap_mknod(const char *path, mode_t mode, dev_t device) {
    std::printf("operation mknod %s %o %u:%u\n", path, unsigned(mode),
                major(device), minor(device));
    struct stat existing{};
    if (__wrap_lstat(path, &existing) == 0) {
        errno = EEXIST;
        return -1;
    }
    return enabled("DRVCTL_MKNOD_FAIL") ? (errno = EACCES, -1) : 0;
}

int __wrap_chmod(const char *path, mode_t mode) {
    std::printf("operation chmod %s %o\n", path, unsigned(mode));
    return enabled("DRVCTL_CHMOD_FAIL") ? (errno = EACCES, -1) : 0;
}

int __wrap_open(const char *path, int flags, ...) {
    if (std::strcmp(path, "/dev/ads_drv_setup") != 0) {
        if (!(flags & O_CREAT))
            return __real_open(path, flags);
        va_list arguments;
        va_start(arguments, flags);
        const auto mode = va_arg(arguments, mode_t);
        va_end(arguments);
        return __real_open(path, flags, mode);
    }
    std::printf("operation open %s %d\n", path, flags & O_ACCMODE);
    if (enabled("DRVCTL_OPEN_FAIL")) {
        errno = EACCES;
        return -1;
    }
    return setupDescriptor;
}

ssize_t __wrap_write(int descriptor, const void *bytes, size_t length) {
    if (descriptor != setupDescriptor && descriptor != -1)
        return __real_write(descriptor, bytes, length);
    std::printf("operation write %d %.*s", descriptor, int(length),
                static_cast<const char *>(bytes));
    if (enabled("DRVCTL_WRITE_INTERRUPTED") && !interruptedWrite) {
        interruptedWrite = true;
        errno = EINTR;
        return -1;
    }
    if (enabled("DRVCTL_SHORT_WRITE"))
        return ssize_t(length - 1);
    if (enabled("DRVCTL_WRITE_FAIL")) {
        errno = EIO;
        return -1;
    }
    return descriptor == setupDescriptor ? ssize_t(length) : -1;
}

int __wrap_unlink(const char *path) {
    std::printf("operation unlink %s\n", path);
    if (enabled("DRVCTL_UNLINK_FAIL") && !std::strcmp(path, "/dev/ads_drv_setup")) {
        errno = EACCES;
        return -1;
    }
    return 0;
}

unsigned __wrap_sleep(unsigned duration) {
    std::printf("operation sleep %u\n", duration);
    return 0;
}

int __wrap_close(int descriptor) {
    if (descriptor != setupDescriptor && descriptor != STDIN_FILENO && descriptor != -1)
        return __real_close(descriptor);
    std::printf("operation close %d\n", descriptor);
    if (descriptor == setupDescriptor && enabled("DRVCTL_CLOSE_FAIL")) {
        errno = EIO;
        return -1;
    }
    return 0;
}
}
