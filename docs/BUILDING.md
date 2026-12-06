# Building and testing on Linux

The userspace build requires Linux, CMake 3.20 or newer, and a C++23 compiler. ADS and SOM use Qt 5.15 or Qt 6. ADS requires Qt Core, Network and Sql with the QSQLITE driver. The Widgets build also requires Qt Gui and Widgets. Tests require Qt Test and Python 3.9 or newer. The controller builds with C++17 and can be built independently. The kernel module uses Kbuild against the target kernel headers.

## Build and install ADS

Build from the repository root in a fresh directory. Set `KOHMAR_QT_MAJOR_VERSION` to `5` or `6` when both versions are installed. Leaving it empty enables CMake's Qt discovery.

```sh
cmake -S . -B build/qt6 -G Ninja -DKOHMAR_QT_MAJOR_VERSION=6 -DBUILD_TESTING=ON
cmake --build build/qt6
ctest --test-dir build/qt6 -N
ctest --test-dir build/qt6 --output-on-failure
cmake --install build/qt6 --prefix /your/prefix
```

The `ADS/` CMake entry point is compatible with the same options. For Ninja Multi-Config, pass `--config Debug` to build and install and `-C Debug` to CTest. `BUILD_TESTING=OFF` builds the production programs with no Qt Test dependency.

| Program | Build resources and data installed under `share/kohmar-firewall` |
| --- | --- |
| `ADS` | `ads-data/` beside the executable and the top-level installation data. The first run seeds the per-user directory with the settings, icon, training files and SQLite database. A local `db_firewall.sqlite` takes precedence over `../Common/db_firewall.sqlite` when running with local overrides. Use `ADS --database path` or pass a database to the CLI explicitly. |
| `SOM` | `flow.samples` and `toRecognize.dat` beside the executable and in the installed `som/` directory. Files in the working directory take precedence. |
| `pst_demo` | Example input in `pst/http.samples`. Run from a directory containing `http.samples`. The demo writes a DOT file there. |
| `kohmar-reader` | Example configuration in `reader/readerd.conf`. Run `kohmar-reader console` or `kohmar-reader daemon` from the directory containing `readerd.conf`. The userspace reader consumes the current ring ABI at `/dev/ads_sniff_mmap`. Commands `stop` and `reconfig` address the running daemon. |
| `ads_drvctl` | Example configuration in `drvctl/module.conf`. Run `ads_drvctl start\|stop\|restart` from the directory containing `module.conf`, with the configured module and ADS paths. |

Installed ADS and SOM resolve data relative to the installed executable as well as local overrides. `CMAKE_INSTALL_BINDIR` and `CMAKE_INSTALL_DATADIR` control executable and data locations. The installation tests use a temporary prefix, an unrelated working directory and an empty user data directory. [Product checks](../tests/test_installed_products.py)

## ADS component boundaries

| CMake target | Sources | Responsibility |
| --- | --- | --- |
| `detection_domain` | `Detection/domain/` | Typed detector inputs and results, alert history, correction state, and model versions. |
| `detection_application` | `Detection/application/` | Alert processing and correction, TCP and flow training, and settings through their application ports. |
| `policy_domain` | `Policy/domain/` | Rule identity and priority, DNS selectors, and automatic rule state. |
| `policy_application` | `Policy/application/` | Reading, changing, publishing, and reconciling policy through `PolicyStore` and `PolicyKernel`. |
| `alert_reactions` | `Application/` | Association of an alert with an automatic rule and coordination of correction and withdrawal. |
| `pst_model`, `som_model` | `PST/`, `SOM/` | Models and sample files used by capture and the corresponding demonstrator. Each links Qt Core. |
| `ads_platform`, `ads_data_paths` | `Common/utils/`, `Common/ads_paths.*` | System services and workers, and location of application data. |
| `packet_capture` | `Common/receiver_*.cpp`, `Common/packet_receiver.*`, `Common/packet_ring.h` | Capture, sessions, windows and evaluation against the current models. |
| `sqlite_policy`, `dns_resolution`, `netlink_transport` | Adapters in `Common/` | SQLite storage, name lookup and kernel transport. |
| `ads_runtime` | `Runtime/`, adapter bindings in `Common/` | Composition, timers, queue draining, background work, and shutdown. |
| `ads_components` | `ADS/` | Qt Widgets for settings, graphs, and rule and alert tables. |

CMake checks direct links. `test_architecture` reads each target's actual links, public link interface and sources and checks them together with the runtime client headers. `test_architecture_rejections` exercises forbidden dependencies. [Target definitions](../cmake/KohmarBuild.cmake)

### Values at the component boundaries

| Value | Creation and conversion |
| --- | --- |
| `TcpSequence`, `FlowFeatures` | Capture prepares a TCP state sequence per session and numerical features per flow window. Scorers borrow these inputs for a synchronous call. The TCP history is a view into session storage. |
| `DetectorScore`, `AlertId`, `Alert` | The capture adapter supplies PST and SOM results and scores from registered detectors. `AnomalyProcessing` publishes observations. `AlertHistory` checks the threshold, assigns alert IDs and owns the retained alerts and correction state. |
| `TrainingSample`, `SomCell`, `ModelVersion`, `PredictorEpoch` | PST and SOM adapters read training samples into their models. Each SOM cell has model state and a corresponding read view. Corrections carry the SOM model version or PST predictor epoch of the observation that created the alert. |
| `RuleMatch`, `RuleId`, `RulePriority`, `DnsSelector` | Policy uses `RuleMatch` for IPv4 criteria. The rule ID identifies a row. The priority and then the ID set its publication order. A DNS selector carries names, last resolved addresses and exceptions. |
| `SavedPolicy`, `AppliedPolicy`, `PublicationResult` | Policy builds a desired snapshot from stored rules. Netlink converts the ordered snapshot to wire records and reads back the confirmed snapshot with per-rule counters. Publication can be applied, rejected or pending. |

| Input | Application scenario | State owner | External effect |
| --- | --- | --- | --- |
| Detector output | `AnomalyProcessing` publishes the score and asks `AlertHistory` to register a threshold crossing | `AlertHistory` owns retention. `AlertReactions` owns the association with an automatic rule. | Subscribers receive scores and alerts. Eligible alerts request a rule through the Policy application. |
| False-alarm correction by `AlertId` | `AlertReactions::correct` coordinates the Detection correction and Policy withdrawal | Detection owns the feedback phase. Policy owns the automatic rule and its status. | The relevant adapter persists feedback before withdrawal. A retry can withdraw a rule after feedback has been saved. |
| Create, edit or remove a rule | `PolicyOperations` coordinates a write and, when connected, publication | Policy owns the resolved criteria and desired order. The SQLite write owns the lock through confirmation or conditional restore. | SQLite commits the desired rules. Netlink publishes the snapshot and reports its status. |

The context tests substitute ports and run without Widgets, SQLite or a live module. Select them with `ctest -R '^test_(detection_context|policy_context|alert_history|saved_policy)$'`. [Detection tests](../tests/test_detection_context.cpp), [Policy tests](../tests/test_policy_context.cpp)

Create a client with `createAdsApplication`. Subscribe to `detectorScore` to receive every observation and `detectorAlert` to receive alerts that meet the threshold. Use `alertHistory(DetectorId)` for history, `somMap()` and `somCell()` for SOM presentation, `correct()` for feedback, and `policyOperations()` for the saved and confirmed policy. `test_headless_client` shows these calls with a file-backed ring, temporary SQLite, and a Netlink fixture. [Client API](../Runtime/application.h), [composition entry points](../Runtime/compose.h), [headless scenario](../tests/test_headless_client.cpp)

Add a detector by supplying a scorer for `TcpSequence` or `FlowFeatures` to `DetectorScorers::registerDetector` at composition. Give it a unique ID, a threshold, and an automatic reaction setting. The scorer can return a winner, a reaction target, and owned feedback data. Supply a writer if the detector accepts correction. Pass the configured registry to `createAdsApplication`. The registered-detector scenario checks scores below and at the threshold, history, and retry after losing an acknowledgement. [Detector registry](../Detection/application/detector_registry.h), [registration fixture](../tests/registered_detector_fixture.h), [scenario](../tests/test_anomaly_processing.cpp)

## Build application operations without Qt Widgets

Disable the Widgets targets to run the domain tests and the application scenarios with Qt Core, Network, Sql, and Test. The same application scenarios are used by ADS.

```sh
cmake -S . -B build/application-tests -G Ninja -DKOHMAR_QT_MAJOR_VERSION=5 \
  -DBUILD_TESTING=ON -DKOHMAR_BUILD_WIDGETS=OFF
cmake --build build/application-tests
ctest --test-dir build/application-tests --output-on-failure
```

The headless build provides `ADS --check-policy database` and `ADS --load-policy [database]` without a Qt Widgets dependency. It also exposes the same `createAdsApplication` entry used by the GUI. A saved mutation that reports `Pending` starts a retry timer in the runtime. An immediate Netlink retry sends the committed snapshot again. Subsequent reconciliation reads the latest desired policy. The boot command returns success only after confirming application of the snapshot.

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

The standalone CMake entry `cmake -S . -B build/driver -DKOHMAR_BUILD_QT=OFF` also builds `ads_drvctl` without Qt. Use `make -C netfilter KDIR=/path/to/kernel/build` to build against another kernel's headers. Build the Qt userspace side and module from the same revision so the Generic Netlink and capture ring versions match. The ring geometry follows the target kernel page size.

## Run the regression suites

Use the CTest command above for userspace. For sanitizer builds, use the presets below. For coverage and the disposable VM setup, see [the test instructions](../tests/README.md).

The packet and signal tests use local fixtures. `test_common_sockets` uses local Unix and TCP sockets. Run it in the test VM if the surrounding sandbox restricts socket sends. The kernel scenarios exercise live hooks and module load and unload, so run those in the disposable VM. The detector suites include held-out synthetic state sequences and packet windows.

## Code quality checks

The [Code quality workflow](../.github/workflows/quality.yml) runs on pull requests and pushes to `main`. Its Ubuntu 24.04 matrix pairs Qt 5.15 and Qt 6 with GCC 14 and Clang 18 across Widgets and headless builds. The workflow records the compiler and Qt package versions, test registration and test reports by revision. Compiler caches are keyed by runner architecture, compiler, Qt major, client, CMake inputs and revision. Check the repository's `main` ruleset separately when making CI a merge condition.

Use the presets from the repository root. Start in a separate build directory for each Qt version or compiler. The compatibility presets under `ADS/` configure the same targets.

```sh
export PATH="/usr/lib/llvm-18/bin:$PATH"
CC=clang-18 CXX=clang++-18 cmake --preset quality -DKOHMAR_QT_MAJOR_VERSION=5
cmake --build --preset quality
ctest --preset quality -N
ctest --preset quality
python3 tools/check_cpp.py build/quality --tidy-runner /usr/lib/llvm-18/bin/run-clang-tidy
```

The C++ checker runs `clang-tidy` on ADS, Application, Common, Detection, Policy, Runtime, PST, SOM and drvctl sources in the compilation database. Clazy checks ADS, Common, Runtime and SOM. The checker rejects warnings above the baseline in `tools/cpp-warnings.txt`. Moving a warning within its file preserves its baseline entry. Run the same command with `--update-baseline` when intentionally updating the analyzer versions or removing verified old warnings. Review the resulting diff.

Run the sanitizer presets in the same way, substituting `asan-ubsan` or `tsan` in all three commands. The ASan preset uses Qt's `minimal` platform to keep leak detection enabled. Qt 5's offscreen plugin leaves platform allocations alive at exit. The TSan preset builds and tests the flow, TCP and capture suites and file-backed ring fixtures. The hosted runner sets `vm.mmap_rnd_bits` to 28 when needed for LLVM 18 TSan. Use a disposable VM with a compatible address layout if your local runtime reports an incompatible layout.

For coverage, configure and build with the `coverage` preset using Clang, then run `python3 tests/run_branch_coverage.py build/coverage` from the repository root with the matching `llvm-profdata` and `llvm-cov` on `PATH`. CI requires 80% branch coverage and uploads the HTML and JSON reports. Forked test processes merge profiles through the LLVM runtime, and coverage fixtures write counters before `_Exit`. The report identifies zero-hash mappings for unused inline definitions and fails on mismatches involving instrumented definitions. The `quality` preset runs the standalone qmake packaging tests. The ASan and coverage checks use the instrumented CMake targets.

From the repository root, check formatting and scripts with the following commands. Replace `HEAD` with the base commit to include committed changes in the formatting check.

```sh
git-clang-format-18 --binary clang-format-18 --extensions cpp,h --diff HEAD -- \
  ADS Application Common Detection Policy Runtime PST SOM drvctl tests config.h ':!tests/kernel'
git ls-files -z -- '*.sh' | xargs -0 -r shellcheck
ruff check tests tools
```

For the kernel, run `make -C netfilter KDIR="$KDIR" V=1 C=2 CF=-Wsparse-error` and `make -C "$KDIR" M="$PWD/tests/kernel" V=1 C=2 CF=-Wsparse-error modules`. Check the patch for `netfilter/`, `tests/kernel/`, `Common/structs.h` and `tests/wire_layout.h` with the kernel's `scripts/checkpatch.pl --no-tree --no-signoff`. The Qt and Kbuild tests compile the same wire-layout assertions. Run tests that load the module on the [disposable netfilter VM](../tests/README.md#запуск-на-стенде-netfilter).
