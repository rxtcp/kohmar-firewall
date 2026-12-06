"""Measure synthetic loopback traffic in the configured netfilter VM."""

import argparse
import json
import mmap
import platform
import resource
import socket
import struct
import subprocess
import time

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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeat", type=int, default=1)
    args = parser.parse_args()
    if args.repeat < 1:
        parser.error("--repeat must be positive")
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
              socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver,
              socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender):
            receiver.bind(("127.0.0.1", 20001))
            receiver.settimeout(2)
            sender.bind(("127.0.0.1", 20000))
            sender.connect(receiver.getsockname())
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
