"""Measure synthetic loopback traffic in the configured netfilter VM."""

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


def measure(fixture, ring, receiver, sender, name, rules, count=PACKETS):
    start_sequence = fixture.publication(ring)[2]
    start_losses = struct.unpack_from("=Q", ring, 16)[0]
    latencies = []
    cpu_start = time.process_time_ns()
    wall_start = time.monotonic_ns()
    for _ in range(count):
        sent_at = time.monotonic_ns()
        sender.send(PAYLOAD)
        fixture.assertEqual(receiver.recv(len(PAYLOAD) + 1), PAYLOAD)
        latencies.append(time.monotonic_ns() - sent_at)
    wall_ns = time.monotonic_ns() - wall_start
    cpu_ns = time.process_time_ns() - cpu_start
    latencies.sort()
    publications = fixture.publication(ring)[2] - start_sequence
    fixture.assertEqual(publications, count)
    print(json.dumps({
        "profile": name, "rules": rules, "ring_bytes": len(ring), "received": count,
        "packets_per_second": count * 1e9 / wall_ns, "cpu_seconds": cpu_ns / 1e9,
        "rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        "rtt_p95_ns": latencies[(count * 95 - 1) // 100],
        "rtt_p99_ns": latencies[(count * 99 - 1) // 100],
        "kernel_losses": struct.unpack_from("=Q", ring, 16)[0] - start_losses,
    }), flush=True)


def burst(fixture, ring, receiver, sender):
    start_sequence = fixture.publication(ring)[2]
    start_losses = struct.unpack_from("=Q", ring, 16)[0]
    for _ in range(BURST_PACKETS):
        sender.send(PAYLOAD)
    publications = fixture.publication(ring)[2] - start_sequence
    capacity = len(ring) // FRAME_SIZE - 1
    fixture.assertGreater(publications, capacity)
    received = 0
    receiver.setblocking(False)
    try:
        while receiver.recv(len(PAYLOAD) + 1):
            received += 1
    except BlockingIOError:
        pass
    finally:
        receiver.settimeout(2)
    print(json.dumps({
        "profile": "burst", "rules": 128, "ring_bytes": len(ring), "sent": BURST_PACKETS,
        "received": received, "ring_slots_overwritten": publications - capacity,
        "kernel_losses": struct.unpack_from("=Q", ring, 16)[0] - start_losses,
    }), flush=True)


def main():
    fixture = NetfilterStandTest()
    print(json.dumps({"kernel": platform.release(), "architecture": platform.machine(),
                      "payload_bytes": len(PAYLOAD), "detectors": [], "logging": "off"}), flush=True)
    with fixture.configure_module(iface="lo", target="local_both", sniffer="on", drop_packets="off",
                                  sniffer_memory_map_size=RING_SIZE, logging="off") as (controller, work):
        subprocess.run([controller, "start", "--lab"], cwd=work, check=True)
        with (fixture.policy_client() as link, open(SETUP_DEVICE, "wb", buffering=0) as setup,
              open(RING_DEVICE, "r+b", buffering=0) as device,
              mmap.mmap(device.fileno(), RING_SIZE, access=mmap.ACCESS_WRITE) as ring,
              socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver,
              socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender):
            receiver.bind(("127.0.0.1", 0))
            receiver.settimeout(2)
            sender.connect(receiver.getsockname())
            measure(fixture, ring, receiver, sender, "observe", 0)
            fixture.assertEqual(fixture.replace_policy(link, []), b"\x01")
            fixture.enable_filtering(setup)
            measure(fixture, ring, receiver, sender, "filter", 0)
            criteria = [(idx, 1, 0, -1, 0, 10000 + idx, 2, 1, ANY_SOURCE | ANY_DESTINATION)
                        for idx in range(1, 129)]
            fixture.assertEqual(fixture.replace_policy(link, criteria), b"\x01")
            measure(fixture, ring, receiver, sender, "filter", len(criteria))
            burst(fixture, ring, receiver, sender)
            measure(fixture, ring, receiver, sender, "recovery", len(criteria), 100)


if __name__ == "__main__":
    main()
