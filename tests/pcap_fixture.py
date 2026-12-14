"""Deterministic classic PCAP records for file evaluation tests."""

import socket
import struct
from pathlib import Path

ASSETS = Path(__file__).resolve().parents[1] / "ADS" / "assets"
START = 1_700_000_000_123_456_789
SECOND = 10**9


def ipv4(protocol, payload, reverse=False, fragment=0):
    addresses = [socket.inet_aton(host) for host in ("10.0.0.8", "192.168.64.3")]
    if reverse:
        addresses.reverse()
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0, fragment,
                       64, protocol, 0, *addresses) + payload


def tcp(flags, seq=0, ack=0, reverse=False):
    ports = (51000, 80) if reverse else (80, 51000)
    return ipv4(6, struct.pack("!HHIIBBHHH", *ports, seq, ack, 0x50, flags, 0, 0, 0), reverse)


def udp(fragment=0, source_port=53):
    return ipv4(17, struct.pack("!HHHH", source_port, 51000, 8, 0), fragment=fragment)


def ethernet(ip, ether_type=0x0800):
    return bytes(12) + struct.pack("!H", ether_type) + ip


def pcap(path, records, *, link=1, endian="<", nanos=True):
    with path.open("wb") as stream:
        stream.write(struct.pack(endian + "IHHIIII", 0xA1B23C4D if nanos else 0xA1B2C3D4,
                                 2, 4, 0, 0, 65535, link))
        for time_ns, frame in records:
            seconds, fraction = divmod(time_ns, SECOND)
            stream.write(struct.pack(endian + "IIII", seconds, fraction if nanos else fraction // 1000,
                                     len(frame), len(frame)))
            stream.write(frame)
