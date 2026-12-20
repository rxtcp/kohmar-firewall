"""Private, same-operator control sockets for the two network namespaces of local-test."""

import hashlib
import ipaddress
import json
import os
import re
import socket
import struct
from types import SimpleNamespace

from .peer import Failure, Peer


def authenticate(channel):
    _, uid, _ = struct.unpack("3i", channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    if uid != os.getuid():
        raise Failure("node_owner")


def send(channel, data):
    channel.sendall(struct.pack("!I", len(data)) + data)


def receive(channel, limit):
    def exact(size):
        data = bytearray()
        while len(data) < size:
            part = channel.recv(size - len(data))
            if not part:
                raise Failure("node_closed")
            data.extend(part)
        return bytes(data)

    size, = struct.unpack("!I", exact(4))
    if size > limit:
        raise Failure("node_limit")
    return exact(size)


def connect(root, role, artifact, adapter):
    channel = socket.socket(socket.AF_UNIX)
    try:
        channel.settimeout(3)
        channel.connect(str(root / role / "control"))
        authenticate(channel)
        hello = json.loads(receive(channel, 4096))
        if (hello["role"] != role or hello["stand"] != "local-test" or hello["version"] != 1
                or hello["agents"].get(adapter) != hashlib.sha256(artifact.read_bytes()).hexdigest()):
            raise Failure("node_mismatch")
        address = ipaddress.IPv4Address(hello["ip"])
        if not address.is_private or address.is_loopback or address.is_link_local or address.is_unspecified:
            raise Failure("node_address")
        return channel, hello
    except BaseException:
        channel.close()
        raise


def probe(cpp, jar):
    nodes = {}
    adapter = {"benchmark_agent_pb": "T02", "benchmark_agent_grpc": "T05"}.get(cpp.name, "T01")
    for role, artifact in (("cpp", cpp), ("java", jar)):
        channel, nodes[role] = connect(cpp.parent / "nodes", role, artifact, adapter)
        with channel:
            send(channel, b"")
    if nodes["cpp"]["ip"] == nodes["java"]["ip"] or nodes["cpp"]["network"] == nodes["java"]["network"]:
        raise Failure("node_isolation")
    return nodes


class NodePeer(Peer):
    remote = True

    def __init__(self, role, artifact, directory, identity, lease, idle, root, nodes):
        self.initialize(role, identity, idle)
        self.directory = directory
        adapter = json.loads((directory / "plan.json").read_bytes())["adapter"]
        self.channel, hello = connect(root, role, artifact, adapter)
        self.clean = False
        self.finished = False
        self.passport = {"before": hello}
        try:
            if hello != nodes[role]:
                raise Failure("node_changed")
            job = dict(identity=identity, lease=lease, server=nodes["java"]["ip"], node=hello)
            send(self.channel, json.dumps(job).encode())
            for name in inputs(role):
                send(self.channel, (directory / name).read_bytes())
            self.pid = int(receive(self.channel, 12))
            self.channel.settimeout(None)
            stream = self.channel.makefile("rwb", buffering=0)
            self.process = SimpleNamespace(stdin=stream, stdout=stream, returncode=None)
        except BaseException:
            self.channel.close()
            raise

    def close(self):
        if self.finished:
            return self.clean
        self.finished = True
        self.process.stdin.close()
        try:
            self.channel.shutdown(socket.SHUT_WR)
            self.channel.settimeout(5)
            # Drain an outstanding control reply on cancellation before the binary trailer.
            while self.channel.recv(1, socket.MSG_PEEK) not in (b"", b"\0"):
                if not self.channel.recv(1):
                    return False
            trailer = json.loads(receive(self.channel, 8192))
            if trailer["identity"] != self.prefix or trailer["after"] != self.passport["before"]:
                return False
            self.passport.update(trailer)
            self.process.returncode = trailer["exit"]
            self.clean = trailer["clean"]
            size = 0
            for _ in range(4096):
                name = receive(self.channel, 64).decode("ascii")
                if not name:
                    return self.clean
                if not re.fullmatch(r"(?:block-\d+\.jsonl|index\.json|sender\.json|polls\.jsonl|handler\.jsonl|commands\.json)", name):
                    raise Failure("node_file")
                data = receive(self.channel, 64 << 20)
                size += len(data)
                if size > 256 << 20:
                    raise Failure("node_limit")
                with (self.directory / name).open("xb") as target:
                    target.write(data)
            return False
        except (OSError, Failure, ValueError, KeyError):
            self.clean = False
            return False
        finally:
            self.channel.close()


def reconcile(attempt, role, node):
    artifact = attempt.cpp if role == "cpp" else attempt.jar
    identity = [attempt.attempt_id, str(attempt.generation), attempt.plan_hash]
    try:
        channel, current = connect(attempt.cpp.parent / "nodes", role, artifact, attempt.plan["adapter"])
        with channel:
            if node.get("before") != current:
                return False
            send(channel, json.dumps(dict(action="reconcile", identity=identity)).encode())
            proof = json.loads(receive(channel, 1024))
            if proof.get("identity") != identity or proof.get("clean") is not True:
                return False
            node.update(after=current, clean=True, pid=proof["pid"], reconciled=True)
            return True
    except (OSError, Failure, ValueError, KeyError):
        return False


def inputs(role):
    keys = ["server.p12", "server.ssl.key-store-password"] if role == "java" else ["device.key"]
    return ["plan.json", "schema.json", "ca.pem", "device.pem", *keys]
