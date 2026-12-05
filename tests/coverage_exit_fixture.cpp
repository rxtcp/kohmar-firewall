#include <cstdio>
#include <cstdlib>
#include <pthread.h>

extern "C" void __llvm_profile_reset_counters();
extern "C" int __llvm_profile_write_file();
extern "C" [[noreturn]] void __real__Exit(int status);

namespace {
const bool collectProfiles = std::getenv("LLVM_PROFILE_FILE") != nullptr;

[[maybe_unused]] const bool installed = [] {
    // Forked workers inherit the parent's counters. Their profiles contain only their own work.
    if (collectProfiles && pthread_atfork(nullptr, nullptr, __llvm_profile_reset_counters) != 0) {
        std::fputs("Cannot reset coverage counters after fork\n", stderr);
        std::abort();
    }
    return true;
}();
} // namespace

extern "C" [[noreturn]] void __wrap__Exit(int status) {
    // The daemon deliberately bypasses atexit when returning from a forked process.
    if (collectProfiles && __llvm_profile_write_file() != 0)
        std::abort();
    __real__Exit(status);
}
