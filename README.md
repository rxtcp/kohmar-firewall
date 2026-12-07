# kohmar-firewall

A research system for observing IPv4 traffic and detecting anomalies. ADS uses a variable-order
Markov model for TCP state sequences and a self-organizing map for flow features. Capture and
filtering run in a Linux kernel module. ADS and the SOM demonstrator use Qt.

## Build and observe traffic

```sh
cmake -S . -B build/ads -DBUILD_TESTING=ON
cmake --build build/ads
ctest --test-dir build/ads --output-on-failure
```

Run the first capture on a disposable Linux VM. Build the matching kernel module and controller
from the same revision, set the interface to `lo` and use `drop_packets=off`. The live stand
checks capture, policy publication, verdicts and cleanup. An installed controller takes an
explicit administrative configuration. [Build guide](docs/BUILDING.md),
[live stand](tests/README.md#запуск-на-стенде-netfilter), [operations](docs/OPERATIONS.md)

After building ADS, `ads_drvctl` and the module, run `sudo ./start.sh` to start the module
and open ADS. Run `sudo ./stop.sh` from another terminal to close ADS and unload the module.
Use the [script setup instructions](docs/OPERATIONS.md#запуск-и-остановка-скриптами) for the
network interface, desktop environment and administrative configuration.

[Kernel ABI and verified profiles](docs/KERNEL-ABI.md)

<img src="kohmar_screen.png" width="400" />

### Installed applications

Build ADS with `cmake -S . -B build/ads` and `cmake --build build/ads`. Run `cmake --install build/ads --prefix /your/prefix` to install ADS, SOM, PST demo and the controller with their default data. ADS installs settings, samples and its SQLite database. ADS seeds missing files in its per-user data directory, normally `$XDG_DATA_HOME/ADS` or `~/.local/share/ADS`. ADS can start from any working directory. With local overrides, ADS looks for `db_firewall.sqlite` in the working directory, then at the historical path `../Common/db_firewall.sqlite`, then in `assets/` when launched from the ADS source directory. Use `ADS --database /path/to/db_firewall.sqlite` to select an explicit database.

New installations exclude `kohmar-reader`. Installing over an older prefix may leave the old executable and example configuration on disk. Use a clean prefix to verify the installed contents.

### Current architecture

`Detection/domain/` and `Detection/application/` own detector scores, alerts, corrections, and training. `Policy/domain/` and `Policy/application/` own saved and applied policy, DNS selectors, and automatic rules. `Application/` connects eligible alerts to automatic rules. `Runtime/` assembles the contexts and owns capture, monitoring, and shutdown. ADS Widgets and headless clients use the same `AdsApplication` operations. `Capture/` handles packet capture and feature extraction. `Policy/adapters/` implements SQLite storage, DNS lookup, and Netlink transport. PST and SOM calculations are shared with their standalone programs. [CMake targets and headless commands](docs/BUILDING.md#ads-component-boundaries)

Register a detector with `DetectorScorers::registerDetector` and pass the registry to `createAdsApplication`. Clients subscribe to `detectorScore` and `detectorAlert` and can read alert history, request SOM views, submit corrections, and manage policy. The tests show how to register a detector and how to consume the application from a client without Widgets. [Application factory](Runtime/compose.h), [registered-detector scenario](tests/test_anomaly_processing.cpp), [headless client](tests/test_headless_client.cpp)

### Detection and rule configuration

ADS expresses TCP surprise on a 0–100 scale. A full window of states at the PST probability floor scores 100. During startup of a connection, only observed states contribute to the score. The supplied window has three states and its alert threshold is 40. An explicit reset, a completed two-sided close, a new opening sequence, or five minutes of inactivity starts a fresh session.

Repeated SYN and SYN-ACK segments for the same handshake leave the PST sequence unchanged. Confirmed TCP false alarms are replayed from the predictor's `.feedback` file on startup. Training from scratch starts a new feedback epoch. The TCP model uses capture time for inactivity and starts a fresh sequence after a gap in observations.

The receiver keeps state for up to 100,000 concurrent TCP sessions. Recording has a separate 16 MiB budget for sequences and record overhead.

The supplied ADS flow model contains seven synthetic profiles. The features are mean IPv4 packet length, distinct sources, ICMP percentage, percentage of low-activity connections, observed opening TCP SYNs, UDP percentage, packets shorter than 80 bytes, packets longer than 2000 bytes, and observed packets per second. A window ends when it reaches its configured packet count or its two-second time limit. IPv4 protocols outside TCP, UDP, and ICMP still contribute to the window totals. A window can produce an automatic rule when its evidence identifies one address pair, direction, and protocol.

The optional `#window N` metadata gives the reference count for scaling the TCP opening, small-packet, and large-packet counts. Distinct sources remain a cardinality. Eight-feature sample files remain supported. ADS uses the same SOM scoring and settings as the demonstrator. A false-alarm correction persists a normal example and rebuilds the model with the same procedure used at startup.

`drvctl start` loads the defragmentation dependency and resolves the configured interface to its kernel identity. `target=local_both` covers local input and output and records one observation per loopback traversal. The single-hook options are `pre_routing`, `local_in`, `forward`, `local_out`, and `post_routing`. The legacy spelling `targert` is accepted. `active_priority` and `active_output_priority` expose the effective priorities in `local_both`. The capture ring keeps the original IPv4 length alongside the stored prefix and observes traffic before verdicts change what is delivered. The driver reports filter counters in `/proc/ads_drv`. Capture uses one reader, and the receiver obtains its ring geometry from the device. Both device nodes default to mode `0600`. Capture and policy operations require `CAP_NET_ADMIN`.

With `drop_packets=on`, `drvctl start` loads the saved policy through `ADS --load-policy` before activating the filter hooks. Set `policy_database` to the database used by ADS and use `policy_loader` when the ADS executable is outside `PATH`. `sniffer=off` keeps filtering active and creates no capture node. The default configuration keeps `drop_packets=off`.

Saved rules are published as one ordered kernel snapshot. All addresses of a DNS selector share its priority. ADS refreshes DNS while running, retains cached addresses through temporary resolver errors, and exposes selectors with no addresses in the rules window. Editing one resolved row pins that address pair, and removing one excludes the pair from future updates. The rules window shows the filter state, rule coverage by earlier rules, and match counts for the active snapshot. Automatic rules expire and are cleared when their owning Netlink client closes. A false alarm saves feedback before attempting to withdraw its automatic rule.

Each detection queue holds the latest 1024 results, separate from the capture-loss and filter counters. Each detector keeps up to 512 alerts. The SOM queue is cleared when a new map replaces the previous model. Manual rule writes, firewall status, DNS refreshes, settings rebuilds, and automatic rule requests use background work.

### Characterization tests

See [tests/README.md](tests/README.md) for the test matrix, coverage commands and isolated netfilter test setup.

### Research references

The architecture was presented at ICIN 2022 and the full paper at FRUCT 32.
[IEEE paper](https://ieeexplore.ieee.org/document/9758121),
[FRUCT paper](https://www.fruct.org/publications/volume-32/fruct32/files/Sta.pdf),
[video presentation](https://youtu.be/8jUGZxco73o)
