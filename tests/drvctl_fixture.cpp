#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

namespace {
constexpr int setupDescriptor = 431;
const char *lastTool = nullptr;
bool enabled(const char *name) { return std::getenv(name) != nullptr; }
}

extern "C" {
int __real_open(const char *, int, ...);
ssize_t __real_write(int, const void *, size_t);
int __real_close(int);

int __wrap_posix_spawnp(pid_t *child, const char *tool, const posix_spawn_file_actions_t *,
                        const posix_spawnattr_t *, char *const argv[], char *const []) {
    std::printf("operation system %s %s\n", tool, argv[1]);
    lastTool = tool;
    *child = 431;
    return 0;
}
pid_t __wrap_waitpid(pid_t child, int *status, int) {
    const bool fail = enabled("DRVCTL_SYSTEM_FAIL") ||
                      (enabled("DRVCTL_INSMOD_FAIL") && !std::strcmp(lastTool, "insmod"));
    *status = fail ? (1 << 8) : 0;
    return child;
}

int __real_lstat(const char *, struct stat *);
int __wrap_lstat(const char *path, struct stat *info) {
    if (std::strcmp(path, "/dev/ads_drv_setup")) return __real_lstat(path, info);
    *info = {};
    if (!enabled("DRVCTL_EXISTING")) { errno = ENOENT; return -1; }
    info->st_mode = std::strcmp(std::getenv("DRVCTL_EXISTING"), "device") ? S_IFREG : S_IFCHR;
    info->st_rdev = makedev(232, 0);
    return 0;
}

int __wrap_mknod(const char *path, mode_t mode, dev_t device) {
    std::printf("operation mknod %s %o %u:%u\n", path, unsigned(mode),
                major(device), minor(device));
    if (enabled("DRVCTL_EXISTING") && !std::strcmp(path, "/dev/ads_drv_setup")) {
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
    return descriptor == setupDescriptor && !enabled("DRVCTL_WRITE_FAIL") ? ssize_t(length) : -1;
}

int __wrap_unlink(const char *path) {
    std::printf("operation unlink %s\n", path);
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
    return 0;
}
}
