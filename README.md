# kohmar-firewall

The build guide covers Qt userspace builds, installation, and headless tests. [Build guide](docs/BUILDING.md)

MVP: Anomaly Detection System for network traffic in real-time using Markov chains and Kohonen SOM


Variable-order Markov chain is used to represent TCP traffic states.
SOM model is used to obtain traffic blurring using some metrics, than cluster it and compare 
anomaly score with pretrained information. 

To obtain the traffic, it used self high-performance solution comprising a kernel module, packet_mmap and queues/threads 
to process the new packets. 

The code does not use any external library, so all the ideas of traffic processing and anomaly detection and UI were implemented in presented C/C++ files.

Initially developed for x86_64, but now it was tested only with Ubuntu/ARM64 and 5.13.0-32-generic Linux Kernel.

Work with my student Roman Сudоv. 
Currently it is only in a research state. Probably, I will add some other detectors/metrics/UI and make proper evaluation of it,
but I have almost no time to work on it. Also I am interesting on some formalization of the logics and prove some theories on it.


Software architecture was presented at <a href = "https://www.icin-conference.org">ICIN 22 conference</a>.
<a href = "https://ieeexplore.ieee.org/document/9758121"> Software architecture in the IEEE paper</a>

Full paper was published at <a href = "https://www.fruct.org/sites/default/files/files/FRUCT32_Program.pdf">FRUCT conference</a>

Link to <a href="https://www.fruct.org/publications/volume-32/fruct32/files/Sta.pdf">Paper PDF</a> <a href = "https://youtu.be/8jUGZxco73o">Video presentation</a>

<img src="kohmar_screen.png" width="400" />


Installation and running: 
1. make the .ko module in ./netfilter using make 
(to build for ARM I had to run in addition: sudo cp /sys/kernel/btf/vmlinux /lib/modules/`uname -r`/build; sudo apt install dwarves)
3. Build the controller from the repository root with `make -C drvctl`.
4. Configure ADS with `cmake -S . -B build/ads` and build it with `cmake --build build/ads`. The build guide also gives the qmake commands for ADS and the SOM demonstrator. [qmake builds](docs/BUILDING.md#build-with-qmake)
5. Use the runtime data copied by qmake or CMake when building ADS.
6. edit ./drvctl/module.conf to specify a network interface 
7. Run `sudo ./ads_drvctl start` from `drvctl/`.
8. Run the built ADS with access to the capture device and the required network capability.
9. ping the specified interface, debug output should scroll. Run youtube/etc to test. Anomaly graph should paint points.
10. To apply saved rules, set `drop_packets=on` and point `policy_database` at the ADS database.
11. it comes with very simple training sets. Record your training sets using a menu (especially for SOM). 





### Installed applications

Build ADS with `cmake -S . -B build/ads` and `cmake --build build/ads`. Run `cmake --install build/ads --prefix /your/prefix` to install ADS, SOM, PST demo, the legacy reader and the controller with their default data. ADS installs settings, samples and its SQLite database. ADS seeds missing files in its per-user data directory, normally `$XDG_DATA_HOME/ADS` or `~/.local/share/ADS`. ADS can start from any working directory. When running with local overrides, a local `db_firewall.sqlite` takes precedence over `../Common/db_firewall.sqlite`. Use `ADS --database /path/to/db_firewall.sqlite` to select an explicit database.

### Current architecture

`Detection/domain/` and `Detection/application/` own detector scores, alerts, corrections, and training. `Policy/domain/` and `Policy/application/` own saved and applied policy, DNS selectors, and automatic rules. `Application/` connects eligible alerts to automatic rules. `Runtime/` assembles the contexts and owns capture, monitoring, and shutdown. ADS Widgets and headless clients use the same `AdsApplication` operations. `Common/` supplies capture, feature extraction, SQLite, and Netlink adapters. PST and SOM calculations are shared with their standalone programs. [CMake targets and headless commands](docs/BUILDING.md#ads-component-boundaries)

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
