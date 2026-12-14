"""Measure synthetic loopback traffic in the configured netfilter VM."""

import argparse
import contextlib
import json
import mmap
import platform
import resource
import selectors
import statistics
import socket
import struct
import subprocess
import time
from pathlib import Path

from test_netfilter_stand import (
    ANY_DESTINATION,
    ANY_SOURCE,
    FRAME_SIZE,
    RING_DEVICE,
    RING_SIZE,
    SETUP_DEVICE,
    NetfilterStandTest,
)

PACKETS = 1000
BURST_PACKETS = 512
PAYLOAD = bytes(range(128))
LONG_PAYLOAD = PAYLOAD * 11


def latency_summary(latencies):
    latencies.sort()
    size = len(latencies)
    return {
        "events": size,
        "median_ns": statistics.median(latencies) if size else None,
        "p95_ns": latencies[(size * 95 - 1) // 100] if size else None,
        "p99_ns": latencies[(size * 99 - 1) // 100] if size else None,
    }


def measure(fixture, ring, receiver, sender, name, rules, trial, count=PACKETS,
            payload=PAYLOAD, captures=True):
    start_sequence = fixture.publication(ring)[2]
    start_losses = struct.unpack_from("=Q", ring, 16)[0]
    latencies = []
    receive_ns = 0
    cpu_start = time.process_time_ns()
    wall_start = time.monotonic_ns()
    for _ in range(count):
        sent_at = time.monotonic_ns()
        sender.send(payload)
        receiving_at = time.monotonic_ns()
        received = receiver.recv(len(payload) + 1)
        received_at = time.monotonic_ns()
        fixture.assertEqual(received, payload)
        receive_ns += received_at - receiving_at
        latencies.append(received_at - sent_at)
    wall_ns = time.monotonic_ns() - wall_start
    cpu_ns = time.process_time_ns() - cpu_start
    publications = fixture.publication(ring)[2] - start_sequence
    losses = struct.unpack_from("=Q", ring, 16)[0] - start_losses
    fixture.assertEqual(publications, count if captures else 0)
    fixture.assertEqual(losses, 0 if captures else count)
    print(json.dumps({
        "profile": name, "trial": trial, "rules": rules, "ring_bytes": len(ring),
        "payload_bytes": len(payload), "received": count, "published": publications,
        "packets_per_second": count * 1e9 / wall_ns, "cpu_seconds": cpu_ns / 1e9,
        "rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        "delivery_latency": latency_summary(latencies), "mean_recv_ns": receive_ns / count,
        "kernel_losses": losses,
    }), flush=True)


def burst(fixture, ring, receiver, sender, trial):
    start_sequence = fixture.publication(ring)[2]
    start_losses = struct.unpack_from("=Q", ring, 16)[0]
    sent_times = []
    latencies = []
    tail = PAYLOAD[4:]
    cpu_start = time.process_time_ns()
    wall_start = time.monotonic_ns()
    for sequence in range(BURST_PACKETS):
        packet = struct.pack("!I", sequence) + tail
        sent_times.append(time.monotonic_ns())
        sender.send(packet)
    send_ns = time.monotonic_ns() - wall_start
    publications = fixture.publication(ring)[2] - start_sequence
    capacity = len(ring) // FRAME_SIZE - 1
    fixture.assertEqual(publications, BURST_PACKETS)
    fixture.assertGreater(publications, capacity)
    receiver.setblocking(False)
    try:
        while True:
            packet = receiver.recv(len(PAYLOAD) + 1)
            received_at = time.monotonic_ns()
            fixture.assertEqual(packet[4:], tail)
            sequence, = struct.unpack_from("!I", packet)
            latencies.append(received_at - sent_times[sequence])
    except BlockingIOError:
        pass
    finally:
        receiver.settimeout(2)
    print(json.dumps({
        "profile": "burst", "trial": trial, "rules": 128, "ring_bytes": len(ring),
        "sent": BURST_PACKETS, "received": len(latencies), "socket_losses": BURST_PACKETS - len(latencies),
        "send_packets_per_second": BURST_PACKETS * 1e9 / send_ns,
        "cpu_seconds": (time.process_time_ns() - cpu_start) / 1e9,
        "rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        "delivery_latency": latency_summary(latencies), "ring_slots_overwritten": publications - capacity,
        "kernel_losses": struct.unpack_from("=Q", ring, 16)[0] - start_losses,
    }), flush=True)



@contextlib.contextmanager
def loopback_pair(source="127.0.0.1"):
    with (socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver,
          socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender):
        receiver.bind(("127.0.0.1", 0))
        receiver.settimeout(2)
        sender.bind((source, 0))
        sender.connect(receiver.getsockname())
        yield receiver, sender


class ApplicationProbe:
    def __init__(self, process):
        self.process = process
        self.selector = selectors.DefaultSelector()
        self.selector.register(process.stdout, selectors.EVENT_READ)

    def snapshot(self):
        self.process.stdin.write(b"snapshot\n")
        deadline = time.monotonic() + 10
        while self.selector.select(max(0, deadline - time.monotonic())):
            line = self.process.stdout.readline()
            if not line:
                break
            if line.startswith(b"{"):
                return json.loads(line)
            if time.monotonic() >= deadline:
                break
        raise RuntimeError(f"capture probe did not return captureStatistics() (exit {self.process.poll()})")

    def wait(self, predicate, timeout=8):
        observations = []
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            snapshot = self.snapshot()
            observations.extend(snapshot["observations"])
            if predicate(snapshot, observations):
                return snapshot, observations
            time.sleep(0.01)
        raise RuntimeError(f"capture probe did not reach expected state: {snapshot}")


@contextlib.contextmanager
def application_probe(executable):
    with subprocess.Popen([executable, "probe"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          bufsize=0) as process:
        probe = ApplicationProbe(process)
        try:
            probe.wait(lambda stats, _: stats["active"])
            yield probe
        finally:
            probe.selector.close()
            if process.poll() is None:
                try:
                    process.stdin.write(b"stop\n")
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                    raise RuntimeError("application did not stop after the capture probe exited") from None
            if process.returncode:
                raise RuntimeError(f"capture probe exited with status {process.returncode}")


COUNTERS = ("captured", "processed", "kernel_losses", "ring_skips", "capture_queue_losses",
            "score_queue_losses", "tcp_untracked_openings", "scores")


def application_phase(fixture, name, trial, baseline, end, sent, delays, overload=False):
    delta = {key: end[key] - baseline[key] for key in COUNTERS}
    fixture.assertTrue(all(value >= 0 for value in delta.values()), delta)
    fixture.assertEqual(sent, delta["captured"] + delta["ring_skips"] + delta["kernel_losses"], delta)
    fixture.assertEqual(delta["captured"], delta["processed"] + delta["capture_queue_losses"], delta)
    fixture.assertEqual(delta["tcp_untracked_openings"], 0)
    fixture.assertEqual((end["capture_queue_depth"], end["score_queue_depth"]), (0, 0))
    losses = sum(delta[key] for key in ("kernel_losses", "ring_skips", "capture_queue_losses",
                                       "score_queue_losses"))
    if overload:
        fixture.assertGreater(losses, 0, delta)
    else:
        fixture.assertEqual(losses, 0, delta)
        fixture.assertEqual(sent, delta["processed"], delta)
        fixture.assertEqual(delta["scores"], len(delays))
    print(json.dumps({"profile": name, "trial": trial, "sent": sent, **delta,
                      "latency_boundary": "monotonic time before last UDP send to ADS SOM score observer",
                      "delivery_latency": latency_summary(delays),
                      "statistics_before": {key: baseline[key] for key in COUNTERS},
                      "statistics_after": {key: end[key] for key in COUNTERS}}), flush=True)


def paced_application(fixture, probe, trial, name, source, windows, pause):
    baseline = probe.snapshot()
    limit = baseline["window_packets"]
    delays = []
    with loopback_pair(source) as (receiver, sender):
        for window in range(windows):
            for index in range(limit):
                sent_at = time.monotonic_ns()
                sender.send(PAYLOAD)
                fixture.assertEqual(receiver.recv(len(PAYLOAD) + 1), PAYLOAD)
                if index + 1 < limit:
                    time.sleep(pause)
            expected = baseline["processed"] + (window + 1) * limit
            end, observed = probe.wait(lambda stats, events, expected=expected:
                                       stats["processed"] >= expected and bool(events))
            fixture.assertEqual(len(observed), 1, observed)
            event = observed[0]
            fixture.assertEqual((event["packets"], event["source"], event["destination"], event["protocol"]),
                                (limit, source, "127.0.0.1", socket.IPPROTO_UDP), event)
            delay = int(event["at_ns"]) - sent_at
            fixture.assertGreaterEqual(delay, 0, event)
            delays.append(delay)
    application_phase(fixture, name, trial, baseline, end, windows * limit, delays)


def overload_application(fixture, probe, trial, count):
    baseline = probe.snapshot()
    with loopback_pair("127.0.0.4") as (_, sender):
        for _ in range(count):
            sender.send(PAYLOAD)
    probe.wait(lambda stats, _: (stats["captured"] + stats["ring_skips"] + stats["kernel_losses"]
                                 == baseline["captured"] + baseline["ring_skips"] + baseline["kernel_losses"]
                                 + count and not stats["capture_queue_depth"]))
    # Flush any partial SOM window and let the application drain its score queue.
    time.sleep(2.2)
    end, _ = probe.wait(lambda stats, _: not stats["score_queue_depth"])
    application_phase(fixture, "overload", trial, baseline, end, count, [], overload=True)


def measure_application(args):
    fixture = NetfilterStandTest()
    print(json.dumps({"kernel": platform.release(), "architecture": platform.machine(),
                      "interface": "lo", "target": "local_out", "filtering": False,
                      "automatic_reaction": False, "ring_bytes": RING_SIZE, "ring_poll_ms": 20,
                      "paced_windows": args.windows, "paced_packet_interval_ms": args.pace_ms,
                      "overload_packets": args.burst_packets}), flush=True)
    for trial in range(1, args.repeat + 1):
        with fixture.configure_module(iface="lo", target="local_out", sniffer="on", drop_packets="off",
                                      sniffer_memory_map_size=RING_SIZE, min_packet_size=0,
                                      priority="first", logging="off") as (controller, work):
            subprocess.run([controller, "start", "--lab"], cwd=work, check=True)
            with application_probe(args.application.resolve()) as probe:
                paced_application(fixture, probe, trial, "normal", "127.0.0.2", args.windows, args.pace_ms / 1000)
                overload_application(fixture, probe, trial, args.burst_packets)
                paced_application(fixture, probe, trial, "recovery", "127.0.0.3", args.windows, args.pace_ms / 1000)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--application", type=Path, help="Measure the full ADS path using receiver_ring_test.")
    parser.add_argument("--windows", type=int, default=5, help="Number of SOM windows per paced phase.")
    parser.add_argument("--pace-ms", type=float, default=40, help="Packet interval during paced phases.")
    parser.add_argument("--burst-packets", type=int, default=BURST_PACKETS)
    args = parser.parse_args()
    if min(args.repeat, args.windows, args.burst_packets, args.pace_ms) <= 0:
        parser.error("repeat, windows, burst packet count and pacing must be positive")
    if args.application:
        measure_application(args)
        return
    fixture = NetfilterStandTest()
    print(json.dumps({"kernel": platform.release(), "architecture": platform.machine(),
                      "page_bytes": mmap.PAGESIZE, "interface": "lo", "target": "local_both",
                      "priority": "first", "detectors": [], "logging": "off"}), flush=True)
    with fixture.configure_module(iface="lo", target="local_both", sniffer="on", drop_packets="off",
                                  sniffer_memory_map_size=RING_SIZE, min_packet_size=0,
                                  priority="first", logging="off") as (controller, work):
        subprocess.run([controller, "start", "--lab"], cwd=work, check=True)
        with (fixture.policy_client() as link, open(SETUP_DEVICE, "wb", buffering=0) as setup,
              open(RING_DEVICE, "r+b", buffering=0) as device,
              mmap.mmap(device.fileno(), RING_SIZE, access=mmap.ACCESS_WRITE) as ring,
              loopback_pair() as (receiver, sender)):

            criteria = [(idx, 1, 0, -1, 0, 10000 + idx, 2, 1, ANY_SOURCE | ANY_DESTINATION)
                        for idx in range(1, 129)]
            for trial in range(1, args.repeat + 1):
                setup.write(b"pass_packets\n")
                measure(fixture, ring, receiver, sender, "observe", 0, trial)
                fixture.assertEqual(fixture.replace_policy(link, []), b"\x01")
                fixture.enable_filtering(setup)
                for rules in (([], criteria) if trial % 2 else (criteria, [])):
                    fixture.assertEqual(fixture.replace_policy(link, rules), b"\x01")
                    measure(fixture, ring, receiver, sender, "filter", len(rules), trial)
                fixture.assertEqual(fixture.replace_policy(link, criteria), b"\x01")
                burst(fixture, ring, receiver, sender, trial)
                measure(fixture, ring, receiver, sender, "recovery", len(criteria), trial, 100)
                fixture.assertEqual(fixture.replace_policy(link, []), b"\x01")
                # The hook also counts size-filtered packets as capture losses.
                for captures in ((True, False) if trial % 2 else (False, True)):
                    setup.write(b"ms 0\n" if captures else b"ms 1500\n")
                    for payload in (PAYLOAD, LONG_PAYLOAD):
                        measure(fixture, ring, receiver, sender, "capture-cost", 0, trial,
                                payload=payload, captures=captures)
                setup.write(b"ms 0\n")


if __name__ == "__main__":
    main()
