# kohmar-firewall

A research system for observing IPv4 traffic and detecting anomalies. ADS uses a variable-order
Markov model for TCP state sequences and a self-organizing map for flow features. Capture and
filtering run in a Linux kernel module. The headless `adsd` process owns capture,
detection, and automatic rules. Spring Boot and Vue provide browser access to devices,
saved policy, training, and experiments.

## Device and browser

```sh
cmake -S ADS -B build/device -DBUILD_TESTING=ON -DKOHMAR_BUILD_EVAL=ON
cmake --build build/device
ctest --test-dir build/device --output-on-failure

(cd web/server && ./gradlew --no-daemon check bootJar)
npm --prefix web/frontend ci
npm --prefix web/frontend run build
```

Build and release the device and web components independently. The device requires Qt 6 Core,
Network, and Sql. The web build uses Java 25, Gradle and Node.js. The first capture can be run on
a disposable Linux VM with the matching kernel module.

On a [local Linux lab VM](docs/WEB-OPERATIONS.md#локальный-стенд-в-clion), open the repository
root in CLion and run **Kohmar Firewall**. It builds the device, starts the web app and
PostgreSQL in Docker, opens https://127.0.0.1:9443 and requests authorization for local
`adsd`. Use **Stop** or run **Kohmar Firewall Stop**. The equivalent terminal commands
after the device build are `./start.sh lab --bin-dir "$PWD/build/device" --open-browser`
and `./stop.sh lab` in another terminal. Use `./start.sh web` and `./stop.sh web` for
the browser and experiments alone.

The [device dashboard](docs/WEB-OPERATIONS.md#управление-firewall-из-браузера) supports
timed monitoring, a trial switch to protection and a full stop with remote restart.
Use [diagnostics and reports](docs/WEB-OPERATIONS.md#наблюдение-и-расследование)
to inspect decisions, review alerts and explore traffic history.

The web interface opens without a login. Anyone who can reach the server shares the
configured browser profile, including its device permissions and experiments. Keep the
default loopback binding unless access is restricted to trusted clients.

To run the web application in Docker, set `KOHMAR_WEB_CREDENTIALS` to the directory
with the HTTPS credentials and PostgreSQL password, then run
`docker compose -f web/compose.yaml up --build -d --wait`. Compose runs PostgreSQL 17
alongside the Spring Boot application. It persists database state and experiment files
in separate named volumes. The web image includes Vue and the offline evaluation tools.

[Docker setup](docs/WEB-OPERATIONS.md#запуск-веб-интерфейса-в-docker) ·
[Device setup, HTTPS registration, and shutdown](docs/WEB-OPERATIONS.md) ·
[Build profiles](docs/BUILDING.md) · [Kernel ABI](docs/KERNEL-ABI.md) ·
[Experiments and CLI](docs/DATASET-EVALUATION.md)

The optional Java/C++ interaction benchmarks include `T20/rabbit-durable` for
local AMQP traffic, `T21/kafka-ordered` for ordered publication and consumer
offset tracking, and `T22` with `nats-core` and `nats-jetstream` delivery
profiles. [RabbitMQ contract](benchmark/README.md#t20-rabbitmq) ·
[Kafka contract](benchmark/README.md#t21-apache-kafka) ·
[NATS contract](benchmark/README.md#t22-nats-и-jetstream) ·
[Build and installation](docs/WEB-OPERATIONS.md#установить-исследовательский-профиль)

### Current architecture

`Detection/domain/` and `Detection/application/` own detector scores, alerts, corrections, and training. `Policy/domain/` and `Policy/application/` own saved and applied policy, DNS selectors, and automatic rules. `Application/` connects eligible alerts to automatic rules. `Runtime/` assembles the contexts and owns capture, monitoring, and shutdown. `adsd` and the administrative CLI use the same `AdsApplication` operations. `Capture/` handles packet capture and feature extraction. `Policy/adapters/` implements SQLite storage, DNS lookup, and Netlink transport. PST and SOM calculations are shared with their standalone programs. [CMake targets and headless commands](docs/BUILDING.md#ads-component-boundaries)

Register a detector with `DetectorScorers::registerDetector` and pass the registry to `createAdsApplication`. Clients subscribe to `detectorScore` and `detectorAlert` and can read alert history, request SOM views, submit corrections, and manage policy. The tests show how to register a detector and how to consume the application from a client without Widgets. [Application factory](Runtime/compose.h), [registered-detector scenario](tests/test_anomaly_processing.cpp), [headless client](tests/test_headless_client.cpp)

### Detection and rule configuration

ADS expresses TCP surprise on a 0–100 scale. A full window of states at the PST probability floor scores 100. During startup of a connection, only observed states contribute to the score. The supplied window has three states and its alert threshold is 40. An explicit reset, a completed two-sided close, a new opening sequence, or five minutes of inactivity starts a fresh session.

Repeated SYN and SYN-ACK segments for the same handshake leave the PST sequence unchanged. Confirmed TCP false alarms are replayed from the predictor's `.feedback` file on startup. Training from scratch starts a new feedback epoch. The TCP model uses capture time for inactivity and starts a fresh sequence after a gap in observations.

The receiver keeps state for up to 100,000 concurrent TCP sessions. Recording has a separate 16 MiB budget for sequences and record overhead.

The supplied ADS flow model contains seven synthetic profiles. The features are mean IPv4 packet length, distinct sources, ICMP percentage, percentage of low-activity connections, observed opening TCP SYNs, UDP percentage, packets shorter than 80 bytes, packets longer than 2000 bytes, and observed packets per second. A window ends when it reaches its configured packet count or its two-second time limit. IPv4 protocols outside TCP, UDP, and ICMP still contribute to the window totals. A window can produce an automatic rule when its evidence identifies one address pair, direction, and protocol.

The optional `#window N` metadata gives the reference count for scaling the TCP opening, small-packet, and large-packet counts. Distinct sources remain a cardinality. Eight-feature sample files remain supported. ADS uses the same SOM scoring and settings as the demonstrator. A false-alarm correction persists a normal example and rebuilds the model with the same procedure used at startup.

`drvctl start` loads the defragmentation dependency and resolves the configured interface to its kernel identity. `target=local_both` covers local input and output and records one observation per loopback traversal. The single-hook options are `pre_routing`, `local_in`, `forward`, `local_out`, and `post_routing`. `active_priority` and `active_output_priority` expose the effective priorities in `local_both`. The capture ring keeps the original IPv4 length alongside the stored prefix and observes traffic before verdicts change what is delivered. The driver reports filter counters in `/proc/ads_drv`. Capture uses one reader, and the receiver obtains its ring geometry from the device. Both device nodes default to mode `0600`. Capture and policy operations require `CAP_NET_ADMIN`.

With `drop_packets=on`, `drvctl start` loads the saved policy through `ADS --load-policy` before activating the filter hooks. Set `policy_database` to the database used by ADS and use `policy_loader` when the ADS executable is outside `PATH`. `sniffer=off` keeps filtering active and creates no capture node. The default configuration keeps `drop_packets=off`.

Saved rules are published as one ordered kernel snapshot. All addresses of a DNS selector share its priority. ADS refreshes DNS while running, retains cached addresses through temporary resolver errors, and exposes selectors with no addresses in the browser policy view. Editing one resolved row pins that address pair, and removing one excludes the pair from future updates. The browser shows the last observed filter state and the desired and confirmed policy. Automatic rules expire and are cleared when their owning Netlink client closes. A false alarm saves feedback before attempting to withdraw its automatic rule.

Each detection queue holds the latest 1024 results, separate from the capture-loss and filter counters. Each detector keeps up to 512 alerts. The SOM queue is cleared when a new map replaces the previous model. Manual rule writes, firewall status, DNS refreshes, settings rebuilds, and automatic rule requests use background work.

### Characterization tests

See [tests/README.md](tests/README.md) for the test matrix, coverage commands and isolated netfilter test setup.

### Research references

The architecture was presented at ICIN 2022 and the full paper at FRUCT 32.
[IEEE paper](https://ieeexplore.ieee.org/document/9758121),
[FRUCT paper](https://www.fruct.org/publications/volume-32/fruct32/files/Sta.pdf),
[video presentation](https://youtu.be/8jUGZxco73o)
