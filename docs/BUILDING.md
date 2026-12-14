# Building and testing on Linux

All Linux userspace targets use ISO C++23, including the controller, test fixtures and benchmarks. Use a compiler and standard library that support the C++23 code in this repository. The Make and qmake builds use the `-std=c++23` spelling. Probe any new library API with the target compiler and standard library before adopting it. The kernel module builds as C through Kbuild against the target kernel headers.

| Profile | Required build and verification tools |
| --- | --- |
| ADS and SOM Widgets | CMake 3.20 or newer, or qmake and GNU Make. Use Qt 5.15 or Qt 6 Core, Network, Sql, Gui and Widgets with QSQLITE. CTest uses Qt Test and Python 3.9 or newer. |
| Headless ADS | CMake 3.20 or newer, Qt 5.15 or Qt 6 Core, Network and Sql with QSQLITE. CTest uses Qt Test and Python 3.9 or newer. |
| Controller only | CMake 3.20 or newer, or GNU Make. Both paths are Qt-free. The qmake entry needs qmake from Qt 5.15 or Qt 6 to generate the Makefile. The controller has no Qt link dependency. The standalone CTest fixture needs Python 3.9 or newer. |
| Quality presets | CMake 3.20 or newer with Ninja and the Widgets dependencies. The coverage runner requires CTest 3.26 or newer and the matching LLVM profiling tools. |

```sh
cmake -S . -B build/controller -G Ninja -DKOHMAR_BUILD_QT=OFF -DBUILD_TESTING=ON
cmake --build build/controller
ctest --test-dir build/controller -N
ctest --test-dir build/controller --output-on-failure
```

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
| `ADS` | `ads-data/` beside the executable and the top-level installation data. The first run seeds the per-user directory with the settings, training files and SQLite database. The GUI bundles the default icon in its resources. With local overrides, ADS checks `db_firewall.sqlite`, `../Common/db_firewall.sqlite` and `assets/db_firewall.sqlite` relative to the working directory. Use `ADS --database path` or pass a database to the CLI explicitly. |
| `SOM` | `flow.samples` and `toRecognize.dat` beside the executable and in the installed `som/` directory. Files in the working directory take precedence. |
| `pst_demo` | Example input in `PST/http.samples`. Run from a directory containing `http.samples` to export the trained PST as a DOT file. |
| `ads_drvctl` | Example configuration in `drvctl/module.conf`. Select an administrative configuration explicitly for installed `start` and `restart`. [Controller operation](#run-the-privileged-controller) |

Installed ADS and SOM resolve data relative to the installed executable as well as local overrides. `CMAKE_INSTALL_BINDIR` and `CMAKE_INSTALL_DATADIR` control executable and data locations. The installation tests use a temporary prefix, an unrelated working directory and an empty user data directory. [Product checks](../tests/test_installed_products.py)

## Run the privileged controller

Install the controller, ADS and the matching module under root-owned directories. Copy the
example configuration to `/etc/kohmar-firewall/module.conf` and set `path_to_ads_drv` to the
absolute directory containing `ads_netfilter.ko`. For filtering, also set absolute
`policy_loader` and `policy_database` paths to the installed ADS binary and administrative SQLite
database. Start in capture mode with `drop_packets=off`.

```sh
sudo /usr/local/bin/ads_drvctl start --config /etc/kohmar-firewall/module.conf
sudo /usr/local/bin/ads_drvctl restart --config /etc/kohmar-firewall/module.conf
sudo /usr/local/bin/ads_drvctl stop
```

The config, module, ADS, SQLite files and their parent directories must be root-owned and
protected against group and other write access. Use real paths without symlinks or relative
components. The installed controller executes `/usr/bin/kmod` for system operations. It runs
children from `/` with a fixed system `PATH` and `LC_ALL=C.UTF-8`. Kernel module loading and unloading
require `CAP_SYS_MODULE`. Creating device nodes requires `CAP_MKNOD` and write access to
`/dev`. Both nodes use mode `0600`. Setup and Generic Netlink rule changes require
`CAP_NET_ADMIN`. The process reading the capture ring requires read and write access to
`/dev/ads_sniff_mmap`.

Each child has 30 seconds to exit and up to one more second to reap after a timeout.
Diagnostics identify the stage and the exit code, signal, or wait failure. Start loads the
saved policy before activating filtering and attempts to unload the module if configuration
fails. Restart validates the replacement before unloading the running module. If the new
start subsequently fails, use a known working config to start again. Stop removes the matching
device nodes after successful unload. After a timeout or failed unload, inspect
`/sys/module/ads_netfilter`, `/proc/devices` and device state before repeating an operation.
Release open capture readers before retrying unload.

On a disposable VM, run `./ads_drvctl start --lab` from the directory containing the source
`module.conf`. This mode accepts its working-directory paths and the VM's environment.
Use `./ads_drvctl stop --lab` to clean up. [Live stand](../tests/README.md#запуск-на-стенде-netfilter)

## Configuration and data paths

ADS resolves settings, samples, feedback, capture configuration and the selected database when
constructing its application and capture components. `--database` selects the database explicitly.
In a working directory containing `ads.settings` or `readerd.conf`, existing local files override
their packaged defaults. On the first installed start, ADS seeds the missing files under
`$XDG_DATA_HOME/ADS` or `~/.local/share/ADS`. It retains existing files and uses the installed
defaults for gaps in a local override.

| File | Keys, values and defaults |
| --- | --- |
| `ads.settings` | `tcp_anomaly_depth` 2–6 states (default 4), `tcp_anomaly_limit` 6–100 (40), `tcp_drop_ports` 1–3 (all, source, destination), `tcp_generate_rules` false. `flow_packs_max_count` 20–300 packets (30), `flow_min_count_packs_in_conn` 0–20 (2), `flow_anomaly_limit` 0–100 (30), `flow_generate_rules` false. `tcp_feedback` 0–99.99 (2), `som_iterations` 20–1000 (150), `som_radius` 1–99 (4), `som_rate` 0.01–1 (0.1). |
| `readerd.conf` | `max_buffer_memory` in bytes (40 MiB default, from one capture record to 64 MiB), `buffer_delay` in milliseconds (100 default, 1–60000) and `logging` as on or off (on by default). Kernel ring geometry comes from the device. ADS accepts the legacy `sniffer_memory_map_size` key and uses the advertised ring size. |
| `module.conf` | `path_to_ads_drv`, `iface`, `target` (default `local_both`), `priority`, `policy_loader`, `policy_database`, `sniffer_memory_map_size` in bytes (4096–67108864), `min_packet_size` in bytes (at least 0) and `sniffer`, `drop_packets`, `logging` as on or off. See the [example](../drvctl/module.conf). |

Replace `targert` with `target` in existing `module.conf` files. If both keys
are present, keep the intended value under `target` and remove `targert`.

Missing ADS keys use their defaults. Invalid values use the same defaults and report the settings
file and key. The GUI, configuration loader and apply scenario share validation ranges for detection and training.
The apply command reports invalid requests and preserves comments and unknown keys when saving
a valid update.

## Training files and correction

PST accepts sequences in the existing whitespace-separated format. One file can contain up to
8 MiB, 65,536 sequences of up to 65,536 bytes each and 1,048,576 state bytes in total. The TCP
feedback journal has a 16 MiB limit per predictor. A line fits up to two state strings encoded
as hex plus the epoch and coefficient. Replay accepts terminated records belonging to the current
epoch and legacy records for samples without an epoch. Append truncates only an incomplete tail
before writing and syncing the next record. Replacing a training set gives it a new epoch.

SOM accepts training files up to 64 MiB, with up to 16,000 records and 2,097,152 coefficients
in a file. It accepts both the eight- and nine-feature traffic formats and the optional `#window`
header. The training limit is 24 billion products of rows, columns, dimension, iterations and
records. The demo reads a recognition vector of up to 64 KiB. If a replacement cannot be prepared,
the last trained map remains active. A correction reports separately whether feedback was saved,
which model was installed or retained and whether Policy confirmed withdrawal. Journal compaction
would need an ordered replay equivalence test using the initial samples, epoch, coefficients and
held-out predictions.

## ADS component boundaries

| CMake target | Sources | Responsibility |
| --- | --- | --- |
| `detection_domain` | `Detection/domain/` | Typed detector inputs and results, alert history, correction state, and model versions. |
| `detection_application` | `Detection/application/` | Alert processing and correction, TCP and flow training, and settings through their application ports. |
| `policy_domain` | `Policy/domain/` | Rule identity and priority, DNS selectors, and automatic rule state. |
| `policy_application` | `Policy/application/` | Reading, changing, publishing, and reconciling policy through `PolicyStore` and `PolicyKernel`. |
| `alert_reactions` | `Application/` | Association of an alert with an automatic rule and coordination of correction and withdrawal. |
| `pst_model`, `som_model` | `PST/`, `SOM/` | Models and sample files used by capture and the corresponding demonstrator. Each links Qt Core. |
| `pst_dot` | `PST/` | DOT exporter used by `pst_demo`. |
| `ads_platform`, `ads_data_paths` | `Platform/`, `Runtime/data/` | System services and workers, and location of application data. |
| `packet_capture` | `Capture/` | Capture, sessions, windows and evaluation against the current models. |
| `sqlite_policy`, `dns_resolution`, `netlink_transport` | `Policy/adapters/sqlite/`, `Policy/adapters/dns/`, `Policy/adapters/netlink/` | SQLite storage, name lookup and kernel transport. |
| `ads_runtime` | `Runtime/` | Composition, timers, queue draining, background work, and shutdown. |
| `ads_components` | `ADS/widgets/` | Qt Widgets for alerts, rules, settings and training. Each Qt Designer form lives beside its implementation. |
| `ads_cli` | `ADS/cli/` | Policy commands used by both application entry points. |
| `ads_policy_messages` | `ADS/messages/` | Localized publication error messages shared by the GUI and CLI. |

`ADS/assets/` holds the default settings, training samples and SQLite template. Both builds copy
these files into `ads-data/` beside the executable. Archived PST graphs live in `ADS/assets/graphs/`,
and the bundled GUI icon lives in `ADS/widgets/resources/`.

CMake checks direct links. `test_architecture` reads each target's actual links, public link interface and sources and checks them together with the runtime client headers. `test_architecture_rejections` exercises forbidden dependencies. [Target definitions](../cmake/KohmarBuild.cmake)

### Values at the component boundaries

| Value | Creation and conversion |
| --- | --- |
| `TcpSequence`, `FlowFeatures` | Capture prepares a TCP state sequence per session and numerical features per flow window. Scorers borrow these inputs for a synchronous call. The TCP history is a view into a snapshot of the session history. |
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

Call the lifecycle, settings and asynchronous submission methods on the application thread.
`submitPolicyChange` copies the command and reserves a writer slot before returning success.
The slot stays reserved through publication of the saved policy notification.
The application owns the write and subsequent reconciliation. The completion runs on the supplied
`QObject`'s thread and is skipped if the client is destroyed before delivery. The write continues
when the client is destroyed. On shutdown the application stops command admission and timers,
waits for accepted settings and feedback work,
wakes and joins capture, and waits for accepted policy writes before releasing their resources.
A pending policy remains durable in SQLite for the next application startup.

`captureStatistics()` reports cumulative counts since receiver construction for kernel capture
losses, skipped ring slots, capture queue losses, score queue losses, and TCP opening attempts
that exceeded the tracking limit. It samples both queue depths in entries and includes the
monotonic sampling time. The owners are read under short locks. The sample contains no packet
addresses or payload. `policySynchronization()` adds confirmation age and the duration in
milliseconds of the last saved-policy operation, including storage and any DNS work.

Add a detector by supplying a scorer for `TcpSequence` or `FlowFeatures` to `DetectorScorers::registerDetector` at composition. Give it a unique ID, a threshold, and an automatic reaction setting. The scorer can return a winner, a reaction target, and owned feedback data. Supply a writer if the detector accepts correction. Pass the configured registry to `createAdsApplication`. The registered-detector scenario checks scores below and at the threshold, history, and retry after losing an acknowledgement. [Detector registry](../Detection/application/detector_registry.h), [registration fixture](../tests/registered_detector_fixture.h), [scenario](../tests/test_anomaly_processing.cpp)

Within `Capture/`, `CaptureTransport` owns the ring worker, packet buffer, loss counters and wakeups.
The ring worker lends its mapping under the transport mutex and clears the pointer before unmapping.
A dequeued packet owns its bytes. The processor releases the transport lock before taking the
processing mutex for sessions, windows and scoring. Training boundaries take the processing mutex
first and then sample the ring cursor under the transport mutex. Model updates take the model-update
mutex before briefly taking the processing mutex, and training runs outside the processing mutex.
Shutdown wakes both capture workers, waits for startup to finish, then joins the ring worker and
processor before releasing their resources. The result queues own their own locks. Scorers borrow their inputs for one call
on the packet worker. They must return promptly and must avoid callbacks into capture. An exception
stops both capture workers and emits a capture error to the application. Feedback writers run on
the correction worker, serialized with scorers, and accept at most 64 KiB per alert.

## Build application operations without Qt Widgets

Disable the Widgets targets to run the domain tests and the application scenarios with Qt Core, Network, Sql, and Test. The same application scenarios are used by ADS.

```sh
cmake -S . -B build/application-tests -G Ninja -DKOHMAR_QT_MAJOR_VERSION=5 \
  -DBUILD_TESTING=ON -DKOHMAR_BUILD_WIDGETS=OFF
cmake --build build/application-tests
ctest --test-dir build/application-tests --output-on-failure
```

The headless build provides `ADS --check-policy database` and `ADS --load-policy [database]` without a Qt Widgets dependency. It also exposes the same `createAdsApplication` entry used by the GUI. A saved mutation that reports `Pending` starts a retry timer in the runtime. An immediate Netlink retry sends the committed snapshot again. Subsequent reconciliation reads the latest desired policy. The boot command returns success only after confirming application of the snapshot.

Use `ADS --initialize-policy database` to create an empty versioned database or migrate an existing one.
`--check-policy` and `--load-policy` read a consistent snapshot with DNS expansion on an in-memory copy.
They accept legacy databases and leave the source file untouched. ADS uses the same canonical database
path for its writer lock and database connection, including when a path passes through a symlink.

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

To select a compiler explicitly, pass `-spec linux-g++` or `-spec linux-clang` and use `-early QMAKE_CXX=/path/to/compiler QMAKE_LINK=/path/to/compiler` before the project path. For `make -C ADS`, pass these options via `QMAKE_ARGS`. For native `make -C drvctl`, use the `CXX` and `LINK` Make arguments.

## Build the driver and controller

```sh
make -C drvctl
make -C netfilter
```

The standalone CMake entry `cmake -S . -B build/driver -DKOHMAR_BUILD_QT=OFF` also builds `ads_drvctl` without Qt. Use `make -C netfilter KDIR=/path/to/kernel/build` to build against another kernel's headers. Build the Qt userspace side and module from the same revision so the Generic Netlink and capture ring versions match. The ring geometry follows the target kernel page size.

## Run the regression suites

Use the CTest command above for userspace. For sanitizer builds, use the presets below. For coverage and the disposable VM setup, see [the test instructions](../tests/README.md).

The TSan preset runs only the three receiver fixtures that use Qt Test through GDB. Qt Test's
watchdog is disabled when it detects the debugger, and CTest still enforces the test timeouts.
This avoids the watchdog shutdown diagnostic reproduced with a minimal Qt Test on Ubuntu 24.04.
The packet workers and all file-ring scenarios still run with TSan. Install GDB and enable tracing
of child processes for this profile. Use `-DKOHMAR_TSAN_QTTEST_GDB=OFF` to retest the watchdog
after a Qt update. Remove the launcher once the minimal fixture and the complete unwrapped suite
pass the repeated TSan run on the supported profile. [Qt Test watchdog](https://github.com/qt/qtbase/blob/v5.15.13-lts-lgpl/src/testlib/qtestcase.cpp)

The packet and signal tests use local fixtures. `test_common_sockets` uses local Unix and TCP sockets. Run it in the test VM if the surrounding sandbox restricts socket sends. The kernel scenarios exercise live hooks and module load and unload, so run those in the disposable VM. The detector suites include held-out synthetic state sequences and packet windows.

## Code quality checks

The [Code quality workflow](../.github/workflows/quality.yml) runs on pull requests and pushes to `main`. Its Ubuntu 24.04 matrix covers Qt 5.15 Widgets with GCC 14, Qt 5.15 headless with Clang 18, Qt 6 Widgets with Clang 18 and Qt 6 headless with GCC 14. The workflow records compiler, standard library and Qt versions, compilation commands, test registration and reports by revision. Compiler caches are keyed by runner architecture, compiler, Qt major, client, CMake inputs and revision. Check the repository's `main` ruleset separately when making CI a merge condition.

The standard checker verifies the last `-std=` option of each C++ compile command. It accepts the ISO spellings `-std=c++23` and `-std=c++2b`. Configure CMake with `-DCMAKE_EXPORT_COMPILE_COMMANDS=ON` and run `python3 tools/check_cxx_standard.py --compile-commands build/quality/compile_commands.json`. To verify Make or qmake, capture a full build's command output and pass it with `--build-log`. The two qmake packaging tests check their build commands and the packaged resources. Run `ctest --preset quality -R '^test_cxx_standard_gate$'` to exercise the checker on accepted and rejected commands.

Use the presets from the repository root. Start in a separate build directory for each Qt version or compiler. The compatibility presets under `ADS/` configure the same targets.

```sh
export PATH="/usr/lib/llvm-18/bin:$PATH"
CC=clang-18 CXX=clang++-18 cmake --preset quality -DKOHMAR_QT_MAJOR_VERSION=5
cmake --build --preset quality
ctest --preset quality -N
ctest --preset quality
python3 tools/check_cpp.py build/quality --tidy-runner /usr/lib/llvm-18/bin/run-clang-tidy
```

The C++ checker runs `clang-tidy` on ADS, Application, Capture, Detection, Platform, Policy, Runtime, PST, SOM, drvctl and tests/support sources in the compilation database. Clazy checks ADS, Capture, Platform, Policy/adapters, Runtime, SOM and tests/support. The checker rejects warnings above the baseline in `tools/cpp-warnings.txt`. Moving a warning within its file preserves its baseline entry. Run the same command with `--update-baseline` when intentionally updating the analyzer versions or removing verified old warnings. Review the resulting diff.

On Ubuntu 24.04, CI uses the C++ headers from `libstdc++-13-dev` for Clazy's Clang 15 frontend. Pass the library's include directories in search order with repeated `--clazy-cxx-include-dir` options when reproducing CI on a machine with newer GCC headers. The checker applies these paths to Clazy's copy of the compilation database.

Run the sanitizer presets in the same way, substituting `asan-ubsan` or `tsan` in all three commands. The ASan preset uses Qt's `minimal` platform to keep leak detection enabled. Qt 5's offscreen plugin leaves platform allocations alive at exit. The TSan preset builds and tests the flow, TCP and capture suites and file-backed ring fixtures. The hosted runner attempts to set `vm.mmap_rnd_bits` to 28 when needed for LLVM 18 TSan. If the runner denies access to the setting, the workflow reports the restriction and runs the TSan tests with the available address layout. Use a disposable VM with a compatible address layout if your local runtime reports an incompatible layout.

For coverage, configure and build with the `coverage` preset using Clang, then run `python3 tests/run_branch_coverage.py build/coverage` from the repository root with the matching `llvm-profdata` and `llvm-cov` on `PATH`. CI requires 80% branch coverage and uploads the HTML and JSON reports. Forked test processes merge profiles through the LLVM runtime, and coverage fixtures write counters before `_Exit`. The report identifies zero-hash mappings for unused inline definitions and fails on mismatches involving instrumented definitions. The `quality` preset runs the standalone qmake packaging tests. The ASan and coverage checks use the instrumented CMake targets.

From the repository root, check formatting and scripts with the following commands. Replace `HEAD` with the base commit to include committed changes in the formatting check.

```sh
git diff --find-renames --no-color --no-ext-diff -U0 HEAD -- \
  ADS Application Capture Common Detection KernelAbi Platform Policy Runtime PST SOM drvctl tests config.h ':!tests/kernel' \
  | clang-format-diff-18 -p1 -binary clang-format-18
git ls-files -z -- '*.sh' | xargs -0 -r shellcheck
ruff check tests tools
```

The formatting command prints a patch if any changed lines need formatting. The historical
`Common` path lets Git match files moved from a pre-migration revision.

For the kernel, run `make -C netfilter KDIR="$KDIR" V=1 C=2 CF=-Wsparse-error` and `make -C "$KDIR" M="$PWD/tests/kernel" V=1 C=2 CF=-Wsparse-error modules`. Use the checkpatch script shipped with those headers.

```sh
python3 tools/check_kernel_patch.py --event workflow_dispatch --headers "$KDIR" \
  --kernel-release "$(cat "$KDIR/include/config/kernel.release")" --report-dir build/kernel
```

For pull requests CI compares the merge base with the tested checkout. For pushes it uses the previous tip, and for manual runs and first pushes it checks the last commit against its first parent, or the empty tree for a root commit. The artifact includes the patch, both object IDs, kernel release, checkpatch version and checksum, full diagnostics and exit statuses. The tool records exceptions for older mapping and allocation APIs and the existing SPDX omissions pending a license decision. Clang-format checks the shared `KernelAbi/ads_abi.h` declarations. Checkpatch accepts the C++ indentation on lines carried over from the previous ABI header.

The Qt and Kbuild tests compile the same wire-layout assertions. [Kernel ABI and verified profiles](KERNEL-ABI.md)

Run tests that load the module on the [disposable netfilter VM](../tests/README.md#запуск-на-стенде-netfilter).

## Offline PCAP evaluator

Enable `-DKOHMAR_BUILD_EVAL=ON` to build `ads_eval`. The target also works with
`-DKOHMAR_BUILD_WIDGETS=OFF` and requires no additional PCAP library. See the
[offline evaluation guide](DATASET-EVALUATION.md) for the PCAP commands, dataset
manifest, score and benchmark outputs, and end-to-end loopback test.
