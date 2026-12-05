# Building and testing on Linux

The Qt userspace targets use Qt 5.15 or Qt 6. The ADS CMake build needs CMake 3.20 or newer, a C++23 compiler, and the Qt Core, Gui, Widgets, Network, and Sql development packages. Running ADS or loading a saved firewall policy also requires the Qt SQLite driver. The tests use Qt Test and Python 3.9 or newer. The kernel module uses kbuild and the matching target kernel headers.

## Build and install ADS

From the repository root, build ADS in a separate directory.

```sh
cmake -S ADS -B build/ads -DBUILD_TESTING=ON
cmake --build build/ads
QT_QPA_PLATFORM=offscreen ctest --test-dir build/ads --output-on-failure
```

The build prepares `ads-data` next to the executable. Install ADS and its assets into a prefix with the following command.

```sh
cmake --install build/ads --prefix /your/prefix
```

The first run seeds the per-user state directory with the bundled settings, icon, training files, and an empty rules database. ADS uses an existing local database before the legacy `../Common/db_firewall.sqlite` in a working-directory setup. Set an explicit database with `ADS --database /path/to/db_firewall.sqlite`.

## Build application operations without Qt Widgets

Disable the Widgets targets to build `ads_application` and run its `QCoreApplication` tests with Qt Core, Network, Sql, and Test.

```sh
cmake -S ADS -B build/application-tests -DBUILD_TESTING=ON -DKOHMAR_BUILD_WIDGETS=OFF
cmake --build build/application-tests --target test_anomaly_processing test_policy_operations
ctest --test-dir build/application-tests -R '^test_(anomaly_processing|policy_operations)$' --output-on-failure
```

## Build with qmake

Point qmake at the project file from a fresh directory. On systems with multiple Qt versions, choose the executable reported by `qmake -v` for the intended version.

```sh
repo_root="$PWD"
build_root="$(mktemp -d)"
mkdir -p "$build_root/ads" "$build_root/som" "$build_root/drvctl"
(cd "$build_root/ads" && qmake "$repo_root/ADS/ADS.pro" && make)
(cd "$build_root/som" && qmake "$repo_root/SOM/SOM.pro" && make)
(cd "$build_root/drvctl" && qmake "$repo_root/drvctl/ads_drvctl.pro" && make)
```

`make -C ADS` can also run qmake in a separate directory. Set `BUILD_DIR` to choose that directory and `QMAKE` to choose the executable. The SOM build copies `flow.samples` and `toRecognize.dat` next to the executable. The demonstrator uses those copies when its working directory contains no replacement files.

## Build the driver and controller

```sh
make -C drvctl
make -C netfilter
```

Use `make -C netfilter KDIR=/path/to/kernel/build` to build against another kernel's headers. Build the Qt userspace side and module from the same revision so the Generic Netlink and capture ring versions match. The ring geometry follows the target kernel page size.

## Run the regression suites

Use the CTest command above for userspace. For sanitizer builds, use the presets below. For coverage and the disposable VM setup, see [the test instructions](../tests/README.md).

The packet and signal tests use local fixtures. `test_common` uses local Unix and TCP sockets. Run it in the test VM if the surrounding sandbox restricts socket sends. The kernel scenarios exercise live hooks and module load and unload, so run those in the disposable VM. The detector suites include held-out synthetic state sequences and packet windows.

## Code quality checks

The [Code quality workflow](../.github/workflows/quality.yml) runs on pull requests and pushes to `main`. It uses Ubuntu 24.04, Qt 5 and LLVM 18. Enable required status checks in the GitHub ruleset for `main` to make passing CI a merge condition.

Use the CMake presets from `ADS/`. The Ninja builds go into separate directories under `build/`.

```sh
(
  cd ADS
  export PATH="/usr/lib/llvm-18/bin:$PATH"
  CC=clang-18 CXX=clang++-18 cmake --preset quality
  cmake --build --preset quality
  ctest --preset quality
)
python3 tools/check_cpp.py build/quality --tidy-runner /usr/lib/llvm-18/bin/run-clang-tidy
```

The C++ checker runs `clang-tidy` on the ADS, Common, PST, SOM and drvctl sources in the compilation database. Clazy checks the ADS, Common and SOM sources. The checker rejects warnings above the baseline in `tools/cpp-warnings.txt`. Moving a warning within its file preserves its baseline entry. Run the same command with `--update-baseline` when intentionally updating the analyzer versions or removing verified old warnings. Review the resulting diff.

Run the sanitizer presets in the same way, substituting `asan-ubsan` or `tsan` in all three commands. The ASan preset uses Qt's `minimal` platform to keep leak detection enabled. Qt 5's offscreen plugin leaves platform allocations alive at exit. The TSan preset builds and tests the packet receiver and its ring fixtures. The hosted runner sets `vm.mmap_rnd_bits` to 28 when needed for LLVM 18 TSan. Use a disposable VM with a compatible address layout if your local runtime reports an incompatible layout.

For coverage, configure and build with the `coverage` preset using Clang, then run `python3 tests/run_branch_coverage.py build/coverage` from the repository root with the matching `llvm-profdata` and `llvm-cov` on `PATH`. CI requires 80% branch coverage and uploads the HTML and JSON reports. Forked test processes merge profiles through the LLVM runtime, and coverage fixtures write counters before `_Exit`. The report identifies zero-hash mappings for unused inline definitions and fails on mismatches involving instrumented definitions. The `quality` preset runs the standalone qmake packaging tests. The ASan and coverage checks use the instrumented CMake targets.

From the repository root, check formatting and scripts with the following commands. Replace `HEAD` with the base commit to include committed changes in the formatting check.

```sh
git-clang-format-18 --binary clang-format-18 --extensions cpp,h --diff HEAD -- \
  ADS Common PST SOM drvctl tests config.h ':!tests/kernel'
git ls-files -z -- '*.sh' | xargs -0 -r shellcheck
ruff check tests tools
```

For the kernel, set `KDIR` to the target kernel headers and run `make -C netfilter KDIR="$KDIR" C=2 CF=-Wsparse-error`. Use `scripts/checkpatch.pl` from the kernel tree on the patch for `netfilter/` and `tests/kernel/`, with `--no-tree --no-signoff`. Run tests that load the module on the [disposable netfilter VM](../tests/README.md#запуск-на-стенде-netfilter).
