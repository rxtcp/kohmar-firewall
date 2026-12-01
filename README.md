# kohmar-firewall

For the verified, unprivileged Qt 5 userspace build commands and known limitations,
see [the build baseline](docs/BUILDING.md).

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
3. make the starter app in ./drvctl (qmake/Qt creator)
4. make userspace ADS in ./ADS (qmake/Qt creator).
5. Use the runtime data copied by qmake or CMake when building ADS.
6. edit ./drvctl/module.conf to specify a network interface 
7. run sudo ads_drvctl start in ./drvctl and check if no errors
8. Run the built ADS with access to the capture device and the required network capability.
9. ping the specified interface, debug output should scroll. Run youtube/etc to test. Anomaly graph should paint points.
10. To apply confirmed rules, enable packet filtering with `drop_packets=on` in the module configuration.
11. it comes with very simple training sets. Record your training sets using a menu (especially for SOM). 





### Installed ADS

Build ADS with `cmake -S ADS -B build/ads` and `cmake --build build/ads`. Run `cmake --install build/ads --prefix /your/prefix` to install the executable and its default settings, samples and SQLite database. ADS seeds missing files in its per-user data directory, normally `$XDG_DATA_HOME/ADS` or `~/.local/share/ADS`. It can start from any working directory. Running from a directory containing `ads.settings` or `readerd.conf` keeps the editable working-directory setup, including the legacy database location `../Common/db_firewall.sqlite`.

### Detection and rule configuration

ADS expresses TCP surprise on a 0–100 scale. A full window of states at the PST probability floor scores 100. During startup of a connection, only observed states contribute to the score. The supplied window has three states and its alert threshold is 40. An explicit reset, a completed two-sided close, a new opening sequence, or five minutes of inactivity starts a fresh session.

Repeated SYN and SYN-ACK segments for the same handshake leave the PST sequence unchanged. Confirmed TCP false alarms are replayed from the predictor's `.feedback` file on startup. Replacing or extending a TCP training sample uses an atomic file update.

The supplied ADS flow model contains six synthetic profiles for a 20-packet window. Its eight features are mean IPv4 packet length, distinct sources, ICMP percentage, percentage of low-activity connections, observed opening TCP SYNs, UDP percentage, packets shorter than 80 bytes, and packets longer than 2000 bytes. The last feature uses the original IPv4 length even when capture stores only a 2000-byte prefix. The default low-activity cutoff is two packets per connection within the window. Starting or stopping a labeled recording starts a new flow window.

An optional `#window N` line follows the dimension in `flow.samples`. ADS scales count features to that reference window when the configured window changes. Existing numeric-only files retain their original raw-count interpretation. ADS measures SOM distances in comparable units using 2000 bytes, the reference packet count and 100 percentage points. The flow score combines the winning neuron's label and the distance to it. A false-alarm correction appends a normal example and updates the winning neuron immediately.

The kernel option `target=local_both` captures incoming and outgoing local IPv4 traffic. Single-hook options are `pre_routing`, `local_in`, `forward`, `local_out`, and `post_routing`. Existing configurations using `targert` are accepted. At `pre_routing` and `local_out` ADS runs after IPv4 defragmentation. `drvctl start` loads `nf_defrag_ipv4` and verifies that the named interface exists before capture starts. Run the module and ADS from the same revision for the versioned capture ring and Generic Netlink protocol. The device nodes default to mode `0600`. Capture and rule management require `CAP_NET_ADMIN`. With `drop_packets=off`, the default, the module captures traffic and passes packets.

User rules are evaluated in ascending SQLite ID order, followed by automatic rules. ADS checks the rule by ID after an inconclusive acknowledgement. A false alarm removes the automatic deny rule created by that alert. At startup ADS reconciles the module’s positive rule IDs with the saved database. DNS rules keep their selectors even when a refresh produces no eligible address pair. An offline lookup falls back to saved addresses. Editing an individual DNS row pins its numeric endpoints and removing a row excludes that pair from subsequent DNS refreshes.

Each detection queue holds the latest 1024 results, with a discard counter in the status bar. Each alert table keeps 512 rows and releases the feedback data when a row is removed. Automatic rules use a background request queue.

### Characterization tests

See [tests/README.md](tests/README.md) for the test matrix, coverage commands and isolated netfilter test setup.
