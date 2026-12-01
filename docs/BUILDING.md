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

The ADS Makefile checked into the repository contains machine-specific Qt paths. The SOM build copies `flow.samples` and `toRecognize.dat` next to the executable. The demonstrator uses those copies when its working directory contains no replacement files.

## Build the driver and controller

```sh
make -C drvctl
make -C netfilter
```

Use `make -C netfilter KDIR=/path/to/kernel/build` to build against another kernel's headers. Build the Qt userspace side and module from the same revision so the Generic Netlink and capture ring versions match. The ring geometry follows the target kernel page size.

## Run the regression suites

Use the CTest command above for userspace. For coverage and the disposable VM setup, see [the test instructions](../tests/README.md).

AddressSanitizer and UndefinedBehaviorSanitizer are available through a separate userspace build.

```sh
cmake -S ADS -B build/sanitized -DBUILD_TESTING=ON \
  -DCMAKE_BUILD_TYPE=Debug \
  -DCMAKE_CXX_FLAGS='-fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer'
cmake --build build/sanitized
QT_QPA_PLATFORM=offscreen ctest --test-dir build/sanitized --output-on-failure
```

The packet and signal tests use local fixtures. `test_common` uses local Unix and TCP sockets. Run it in the test VM if the surrounding sandbox restricts socket sends. The kernel scenarios exercise live hooks and module load and unload, so run those in the disposable VM. The detector suites include held-out synthetic state sequences and packet windows.
