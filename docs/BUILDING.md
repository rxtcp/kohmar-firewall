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

## ADS component boundaries

| CMake target | Sources | Responsibility |
| --- | --- | --- |
| `detection_domain` | `Detection/domain/` | Typed detector inputs and results, alert history, correction state, and model versions. |
| `detection_application` | `Detection/application/` | Alert processing and correction, TCP and flow training, and settings through their application ports. |
| `policy_domain` | `Policy/domain/` | Rule identity and priority, DNS selectors, and automatic rule state. |
| `policy_application` | `Policy/application/` | Reading, changing, publishing, and reconciling policy through `PolicyStore` and `PolicyKernel`. |
| `alert_reactions` | `Application/` | Association of an alert with an automatic rule and coordination of correction and withdrawal. |
| `ads_runtime` | `Runtime/`, adapters in `Common/` | Composition, timers, queue draining, background work, and shutdown. |
| `ads_components` | `ADS/` | Qt Widgets for settings, graphs, and rule and alert tables. |

`ads_model_support` shares the PST and SOM implementations. `ads_common` provides capture and feature extraction, SQLite access, and Netlink transport. CMake checks direct links. `test_architecture` verifies the transitive graph and permitted includes, and `test_architecture_rejections` exercises forbidden dependencies. [Target definitions](../ADS/CMakeLists.txt)

Create a client with `createAdsApplication`. Subscribe to `detectorScore` to receive every observation and `detectorAlert` to receive alerts that meet the threshold. Use `alertHistory(DetectorId)` for history, `somMap()` and `somCell()` for SOM presentation, `correct()` for feedback, and `policyOperations()` for the saved and confirmed policy. `test_headless_client` shows these calls with a file-backed ring, temporary SQLite, and a Netlink fixture. [Client API](../Runtime/application.h), [composition entry points](../Runtime/compose.h), [headless scenario](../tests/test_headless_client.cpp)

Add a detector by supplying a scorer for `TcpSequence` or `FlowFeatures` to `DetectorScorers::registerDetector` at composition. Give it a unique ID, a threshold, and an automatic reaction setting. The scorer can return a winner, a reaction target, and owned feedback data. Supply a writer if the detector accepts correction. Pass the configured registry to `createAdsApplication`. The registered-detector scenario checks scores below and at the threshold, history, and retry after losing an acknowledgement. [Detector contract](../Detection/domain/detection_input.h), [registration fixture](../tests/registered_detector_fixture.h), [scenario](../tests/test_anomaly_processing.cpp)

## Build application operations without Qt Widgets

Disable the Widgets targets to run the domain tests and the application scenarios with Qt Core, Network, Sql, and Test. The same application scenarios are used by ADS.

```sh
cmake -S ADS -B build/application-tests -DBUILD_TESTING=ON -DKOHMAR_BUILD_WIDGETS=OFF
cmake --build build/application-tests
ctest --test-dir build/application-tests --output-on-failure
```

To build the scenarios with only their context implementations and test ports, build the `test_detection_context` and `test_policy_context` targets. The full headless build also runs the shared client, SQLite, Netlink, and capture scenarios. [Test matrix](../tests/README.md)

```sh
filter='^test_(architecture(_rejections)?|detection_context|policy_context|headless_client|receiver_ring_application.*)$'
ctest --test-dir build/application-tests -N -R "$filter"
ctest --test-dir build/application-tests -R "$filter" --output-on-failure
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

The packet and signal tests use local fixtures. `test_common_sockets` uses local Unix and TCP sockets. Run it in the test VM if the surrounding sandbox restricts socket sends. The kernel scenarios exercise live hooks and module load and unload, so run those in the disposable VM. The detector suites include held-out synthetic state sequences and packet windows.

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

The C++ checker runs `clang-tidy` on ADS, Application, Common, Detection, Policy, Runtime, PST, SOM and drvctl sources in the compilation database. Clazy checks ADS, Common, Runtime and SOM. The checker rejects warnings above the baseline in `tools/cpp-warnings.txt`. Moving a warning within its file preserves its baseline entry. Run the same command with `--update-baseline` when intentionally updating the analyzer versions or removing verified old warnings. Review the resulting diff.

Run the sanitizer presets in the same way, substituting `asan-ubsan` or `tsan` in all three commands. The ASan preset uses Qt's `minimal` platform to keep leak detection enabled. Qt 5's offscreen plugin leaves platform allocations alive at exit. The TSan preset builds and tests the packet receiver and its ring fixtures. The hosted runner sets `vm.mmap_rnd_bits` to 28 when needed for LLVM 18 TSan. Use a disposable VM with a compatible address layout if your local runtime reports an incompatible layout.

For coverage, configure and build with the `coverage` preset using Clang, then run `python3 tests/run_branch_coverage.py build/coverage` from the repository root with the matching `llvm-profdata` and `llvm-cov` on `PATH`. CI requires 80% branch coverage and uploads the HTML and JSON reports. Forked test processes merge profiles through the LLVM runtime, and coverage fixtures write counters before `_Exit`. The report identifies zero-hash mappings for unused inline definitions and fails on mismatches involving instrumented definitions. The `quality` preset runs the standalone qmake packaging tests. The ASan and coverage checks use the instrumented CMake targets.

From the repository root, check formatting and scripts with the following commands. Replace `HEAD` with the base commit to include committed changes in the formatting check.

```sh
git-clang-format-18 --binary clang-format-18 --extensions cpp,h --diff HEAD -- \
  ADS Application Common Detection Policy Runtime PST SOM drvctl tests config.h ':!tests/kernel'
git ls-files -z -- '*.sh' | xargs -0 -r shellcheck
ruff check tests tools
```

For the kernel, set `KDIR` to the target kernel headers and run `make -C netfilter KDIR="$KDIR" C=2 CF=-Wsparse-error`. Use `scripts/checkpatch.pl` from the kernel tree on the patch for `netfilter/` and `tests/kernel/`, with `--no-tree --no-signoff`. Run tests that load the module on the [disposable netfilter VM](../tests/README.md#запуск-на-стенде-netfilter).
