"""Lease one loopback Mosquitto process to an experimental MQTT attempt."""

import ctypes
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import time


def start_ticks(pid):
    from .peer import process_identity

    identity = process_identity(pid)
    return identity["start_ticks"] if identity else None


class Broker:
    def __init__(self, executable, directory, topic, *, drop_caps=False):
        self.executable = executable
        self.directory = directory
        self.topic = topic
        self.process = None
        self.port = 0
        self.version = ""
        self.samples = []
        self.drop_caps = drop_caps

    def start(self, startup_s=4):
        from .executor import store
        from .peer import DROP_CAPS, Failure

        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            self.port = reserve.getsockname()[1]
        (self.directory / "broker.acl").write_text(
            f"user cpp\ntopic write {self.topic}/cpp/to-java/+\ntopic read {self.topic}/java/to-cpp/+\n"
            f"user java\ntopic read {self.topic}/cpp/to-java/+\ntopic write {self.topic}/java/to-cpp/+\n")
        (self.directory / "broker.conf").write_text(
            f"listener {self.port} 127.0.0.1\nprotocol mqtt\nallow_anonymous false\n"
            "require_certificate true\nuse_identity_as_username true\n"
            "cafile ca.pem\ncertfile server.pem\nkeyfile server.key\ntls_version tlsv1.2\n"
            "acl_file broker.acl\npersistence false\nretain_available false\nqueue_qos0_messages false\n"
            "max_connections 8\nmax_inflight_messages 1\nmax_queued_messages 512\nmax_queued_bytes 67108864\n"
            "max_packet_size 1052672\nmessage_size_limit 1048576\nlog_dest stdout\n")
        log = self.directory / "broker.log"
        command = [sys.executable, "-B", __file__, str(os.getpid()), str(self.executable)]
        if self.drop_caps:
            command = [*DROP_CAPS, *command]
        with log.open("wb") as stream:
            self.process = subprocess.Popen(
                command,
                cwd=self.directory, stdin=subprocess.DEVNULL, stdout=stream, stderr=subprocess.STDOUT,
                start_new_session=True, umask=0o077,
                env={"PATH": "/usr/bin:/bin", "LANG": "C"})
        store(self.directory, "broker-owner.json", {"pid": self.pid, "start_ticks": start_ticks(self.pid)})
        until = time.monotonic() + startup_s
        while time.monotonic() < until and self.process.poll() is None:
            ready = re.search(rb"mosquitto version ([0-9.]+) running", log.read_bytes())
            if ready:
                self.version = ready[1].decode("ascii")
                return
            time.sleep(0.02)
        raise Failure("broker_start")

    @property
    def pid(self):
        return self.process.pid

    def stop(self):
        from .peer import group

        if self.process is None:
            return True
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(2)
            except subprocess.TimeoutExpired:
                self.process.kill()
                try:
                    self.process.wait(1)
                except subprocess.TimeoutExpired:
                    return False
        return not group(self.pid)

    @staticmethod
    def cleaned(directory):
        try:
            owner = json.loads((directory / "broker-owner.json").read_text())
            recorded = owner["start_ticks"]
            return recorded is None or start_ticks(owner["pid"]) != recorded
        except FileNotFoundError:
            return True
        except (OSError, ValueError, KeyError):
            return False

    def report(self):
        return dict(version=self.version, placement="same_host", pid=self.pid if self.process else None,
                    port=self.port, topic=self.topic, protocol="MQTT 3.1.1", security="mtls_acl",
                    clean_session=True, persistence=False, retained_messages=False, max_in_flight=1,
                    queue_capacity=512, queue_bytes=67108864, persisted_bytes=0, resources=self.samples)


if __name__ == "__main__":
    parent, executable = int(sys.argv[1]), Path(sys.argv[2])
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(1, signal.SIGTERM, 0, 0, 0) != 0 or os.getppid() != parent:
        sys.exit(1)
    os.execv("/usr/bin/prlimit", ["/usr/bin/prlimit", "--as=268435456", "--core=0", "--nofile=64",
                                  "--fsize=67108864", "--cpu=120", "--", str(executable), "-c", "broker.conf"])
