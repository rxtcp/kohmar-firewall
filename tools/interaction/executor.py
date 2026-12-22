"""Unprivileged local coordinator for the echo self-check, independent of the data socket."""

import fcntl
import hashlib
import json
import os
import secrets
import shutil
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

from .passport import ROOT, snapshot
from .peer import Failure, Peer, group, process_identity, resources


@dataclass(frozen=True)
class Window:
    start: int
    warmup: int
    measure: int
    drain: int
    cooldown: int

    def __post_init__(self):
        if min(self.start, self.warmup, self.drain, self.cooldown) < 0 or self.measure <= 0:
            raise ValueError("window")

    def phase(self, instant):
        offset = instant - self.start
        if offset < 0:
            return "ready"
        for name in ("warmup", "measure", "drain", "cooldown"):
            length = getattr(self, name)
            if offset < length:
                return name
            offset -= length
        return "done"


def identifier():
    value = ((time.time_ns() // 1000000) << 80) | (7 << 76) | (secrets.randbits(12) << 64)
    return str(uuid.UUID(int=value | (2 << 62) | secrets.randbits(62)))


def store(directory, name, data):
    temporary = directory / (name + ".part")
    with temporary.open("x", encoding="utf-8") as file:
        json.dump(data, file, sort_keys=True)
        file.flush()
        os.fsync(file.fileno())
    temporary.replace(directory / name)


class LocalAttempt:
    def __init__(self, base, cpp, jar, *, attempt_id=None, generation=1, idle_s=15, lease_s=60, long_run=False):
        self.attempt_id = attempt_id or identifier()
        parsed = uuid.UUID(self.attempt_id)
        if str(parsed) != self.attempt_id or parsed.version != 7 or not 1 <= generation < 10**9:
            raise ValueError("identity")
        if not 1 <= lease_s <= (280000 if long_run else 120) or not 0 < idle_s <= 15:
            raise ValueError("lease")
        self.generation = generation
        self.path = base / self.attempt_id
        self.work = self.path / "work"
        self.cpp = cpp
        self.jar = jar
        self.java = shutil.which("java")
        if not self.java:
            raise ValueError("java")
        self.idle = idle_s
        self.lease = lease_s
        self.nonce = secrets.token_hex(32)
        self.nodes = {}
        self.peers = {}
        self.agents = {}
        self.phase = "queued"
        self.reason = "interrupted"
        self.events = []
        self.long_run = long_run
        self.status_interval = 300 if long_run else 0
        self.next_status = 0
        self.tracked_lease = None
        self.drop_peer_caps = False
        self.plan = json.loads((ROOT / "contracts/benchmark/v1/self-check.json").read_bytes())
        self.plan.update(lease_s=lease_s, idle_ms=int(idle_s * 1000))
        self.encoded = json.dumps(self.plan, sort_keys=True, separators=(",", ":")).encode()
        self.plan_hash = hashlib.sha256(self.encoded).hexdigest()

    def accepts(self, response):
        return all(response.get(k) == v for k, v in (("attempt_id", self.attempt_id),
                   ("generation", self.generation), ("plan", self.plan_hash)))

    def quarantined(self):
        return (self.path / "lease").exists()

    def __enter__(self):
        self.path.mkdir(mode=0o700, parents=True, exist_ok=False)
        self.tracked_lease = {"attempt_id": self.attempt_id, "generation": self.generation, "plan": self.plan_hash,
                              "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                              "owner": process_identity(os.getpid()), "members": {}}
        store(self.path, "lease", self.tracked_lease)
        (self.path / "plan.json").write_bytes(self.encoded)
        store(self.path, "before.json", snapshot(self, "before"))
        self.work.mkdir(mode=0o700)
        self.phase = "preparing"
        self.deadline = time.monotonic() + self.lease
        return self

    def _provision(self, role, directory):
        (directory / "plan.json").write_bytes(self.encoded)

    def track(self, role, pid):
        if self.tracked_lease is not None:
            member = process_identity(pid)
            if member is None:
                raise Failure("agent_exit")
            self.tracked_lease["members"][role] = member
            store(self.path, "lease", self.tracked_lease)

    def prepare(self, cancelled=lambda: False):
        identity = [self.attempt_id, str(self.generation), self.plan_hash]
        startup = self.plan["manifest"]["plan"]["settings"]["quotas"]["startup_s"] if self.long_run else 30
        until = min(self.deadline, time.monotonic() + startup)
        for role, artifact in (("cpp", self.cpp), ("java", self.jar)):
            directory = self.work / role
            directory.mkdir()
            self._provision(role, directory)
            if self.nodes:
                from .nodes import NodePeer
                self.peers[role] = NodePeer(role, artifact, directory, identity, self.lease, self.idle,
                                            self.cpp.parent / "nodes", self.nodes)
            else:
                self.peers[role] = Peer(role, artifact, self.java, directory, identity, self.lease, self.idle,
                                        private=self.plan["adapter"] in ("T06", "T07", "T10", "T12", "T13", "T18", "T19", "T20", "T21", "T22"),
                                        native_access=self.plan["adapter"] in ("T07", "T13", "T19"), drop_caps=self.drop_peer_caps,
                                        file_limit=96 if self.plan["adapter"] == "T18" and role == "java" else 64,
                                        address_mib=2048 if self.plan["adapter"] == "T19" else None)
                self.track(role, self.peers[role].pid)
        for peer in self.peers.values():
            peer.cancelled = cancelled
            peer.ready(until, self.plan["adapter"])
        listener = "cpp" if self.plan["adapter"] == "echo" else "java"
        self._both("link", "ready", f"{self.peers[listener].port}:{self.nonce}")
        self.phase = "ready"

    def _both(self, command, expected=None, argument="-"):
        until = min(self.deadline, time.monotonic() + self.idle)
        if until <= time.monotonic():
            raise Failure("lease_expired")
        for peer in self.peers.values():
            peer.send(command, argument)
        replies = {role: peer.started(until) if command == "start" else peer.receive(until)
                   for role, peer in self.peers.items()}
        if expected and any(value != expected for value in replies.values()):
            raise Failure("data_lost" if "disconnected" in replies.values() else "state_mismatch")
        if command == "status":
            now = time.monotonic()
            if now < self.next_status:
                return replies
            self.next_status = now + self.status_interval
        if len(self.events) >= 2048:
            raise Failure("event_limit")
        self.events.append({"command": command, "phase": self.phase, "time_ns": str(time.monotonic_ns()),
                            "sequence": next(iter(self.peers.values())).sequence})
        return replies

    def start(self):
        self._both("start", "running")
        self.phase = "warming_up"

    def status(self):
        return self._both("status")

    def drop_data(self):
        self._both("drop", "disconnected")

    def stop(self, reason):
        self.reason = reason

    @staticmethod
    def _wait(instant, cancelled):
        while True:
            if cancelled():
                raise Failure("cancelled")
            left = instant - time.monotonic_ns()
            if left <= 0:
                return
            time.sleep(min(left / 1e9, 0.01))

    def _run(self, cancelled):
        if cancelled():
            raise Failure("cancelled")
        self.prepare(cancelled)
        self.start()
        ms = 1000000
        timing = Window(time.monotonic_ns(), *(self.plan[name + "_ms"] * ms for name in
                                              ("warmup", "measure", "drain", "cooldown")))
        self._both("warm", "running")
        origin = timing.start + timing.warmup
        self._wait(origin, cancelled)
        self.phase = "measuring"
        self._both("reset", "measuring")
        for i in range(self.plan["measure_pairs"]):
            self._wait(origin + i * self.plan["interval_ms"] * ms, cancelled)
            if timing.phase(time.monotonic_ns()) != "measure":
                raise Failure("generator_lag")
            self._both("sample", "measuring")
            for peer in self.peers.values():
                peer.record(self.nonce)
            self.events[-1]["resources"] = resources(self.peers.values(), self.work)
        self._wait(origin + timing.measure, cancelled)
        self.phase = "draining"
        self._both("drain", "drained")
        end = origin + timing.measure + timing.drain
        self._wait(end, cancelled)
        self.phase = "cooldown"
        self._wait(end + timing.cooldown, cancelled)
        summaries = self._both("report")
        self.phase = "writing"
        for role, data in summaries.items():
            tx, rx, count, sent, received = data.split()
            peer = self.peers[role]
            self.agents[role] = {"sent": int(tx), "received": int(rx), "verified": int(count),
                                 "resolution_ns": peer.resolution, "plan": self.plan_hash,
                                 "sent_hash": sent, "received_hash": received}
            store(self.path, role + ".json", self.agents[role])
            if cancelled():
                raise Failure("cancelled")
        self.phase = "validating"
        for role, peer in self.peers.items():
            report = self.agents[role]
            if (any(report[k] != self.plan["measure_pairs"] for k in ("sent", "received", "verified")) or report["sent_hash"] != peer.sent.hexdigest()
                    or report["received_hash"] != peer.received.hexdigest()):
                raise Failure("mismatch")
        self._both("stop", "stopped")
        self.stop("ok")

    def preserve_incomplete(self, roles):
        for role in roles:
            source = self.work / role
            index = source / "index.json"
            if not index.is_file() or index.is_symlink():
                continue
            destination = self.path / role
            if destination.exists():
                continue
            staging = self.path / (role + ".partial")
            try:
                staging.mkdir(mode=0o700)
                shutil.copyfile(index, staging / "index.json")
                for block in source.glob("block-*.jsonl"):
                    if block.is_file() and not block.is_symlink():
                        shutil.copyfile(block, staging / block.name)
                staging.rename(destination)
            except OSError:
                shutil.rmtree(staging, ignore_errors=True)
                self.agents.setdefault(role, {})["partial_error"] = "artifact_write_failed"

    def cleanup_channel(self):
        return True

    def __exit__(self, kind, value, traceback):
        if isinstance(value, Failure):
            self.reason = str(value)
        elif kind:
            self.reason = "executor_error"
        clean = all([peer.close() for peer in self.peers.values()])
        if self.nodes:
            for role, peer in self.peers.items():
                self.agents.setdefault(role, {})["node"] = peer.passport
        if self.reason == "ok" and any(peer.process.returncode != 0 for peer in self.peers.values()):
            self.reason = "agent_exit"
        # No retry or reconciliation needs a private key.
        if self.nodes and self.work.exists():
            from .nodes import inputs
            for role in ("cpp", "java"):
                for name in inputs(role):
                    (self.work / role / name).unlink(missing_ok=True)
            if (self.work / "tls").exists():
                shutil.rmtree(self.work / "tls")
        if self.plan["adapter"] in ("T10", "T20", "T21", "T22"):
            clean = self.cleanup_channel() and clean
        else:
            clean = clean and self.cleanup_channel()
        if clean:
            shutil.rmtree(self.work)
        else:
            self.reason = "cleanup_unproven"
        store(self.path, "after.json", snapshot(self, "after"))
        status = {"ok": "complete", "cancelled": "cancelled", "interrupted": "interrupted"}.get(self.reason, "failed")
        record = {"status": status, "reason": self.reason, "attempt_id": self.attempt_id,
                  "generation": self.generation, "plan": self.plan_hash, "last_phase": self.phase, "clean": clean,
                  "processes": {} if self.nodes else {k: peer.pid for k, peer in self.peers.items()}, "agents": self.agents}
        if self.long_run or self.plan["adapter"] in ("T06", "T07", "T08", "T09", "T10", "T11", "T12", "T13"):
            record["complete"] = self.reason == "ok"
        if self.plan["adapter"] in ("T08", "T09", "T11"):
            record["agent_exit"] = {role: peer.process.returncode for role, peer in self.peers.items()}
        store(self.path, "events.json", self.events)
        store(self.path, "result.json", record)
        if clean:
            (self.path / "lease").unlink()
        return isinstance(value, (Failure, OSError, ValueError))

    def reconcile(self):
        record = json.loads((self.path / "result.json").read_bytes())
        if not self.accepts(record) or any(group(pid) for pid in record["processes"].values()):
            return False
        from .nodes import reconcile
        for role, data in record["agents"].items():
            node = data.get("node")
            if node and not node.get("clean") and not reconcile(self, role, node):
                return False
        if not self.cleanup_channel():
            return False
        record["clean"] = True
        store(self.path, "result.json", record)
        if self.work.is_dir():
            shutil.rmtree(self.work)
        (self.path / "lease").unlink(missing_ok=True)
        return True

    def recovery_phase(self, lease):
        return "unknown"

    def _work_has_process(self):
        directory = self.work.resolve()
        for entry in Path("/proc").iterdir():
            try:
                if entry.name.isdecimal() and entry.stat().st_uid == os.getuid():
                    if (entry / "cwd").readlink().is_relative_to(directory):
                        return True
            except (FileNotFoundError, PermissionError, ProcessLookupError):
                continue
        return False

    def recover_local(self):
        request = self.plan.get("manifest", {}).get("request", {})
        if request.get("placement") == "two_hosts" or request.get("scenario", {}).get("id") == "S08":
            return False
        marker = self.path / "lease"
        try:
            # The active coordinator replaces its marker as it registers participants.
            fd = os.open(marker, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd, "rb") as locked:
                fcntl.flock(locked, fcntl.LOCK_EX | fcntl.LOCK_NB)
                lease = json.load(locked)
                if not self.accepts(lease) or not lease["owner"]:
                    return False
                boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
                same_boot = lease.get("boot_id", boot) == boot
                if same_boot and process_identity(lease["owner"]["pid"]) == lease["owner"]:
                    return False
                until = time.monotonic() + 8
                while self._work_has_process() or (same_boot and any(
                        process_identity(int(process.name)) for member in lease["members"].values()
                        for process in group(member["pid"]))):
                    if time.monotonic() >= until:
                        return False
                    time.sleep(0.1)
                if not os.path.samestat(os.fstat(locked.fileno()), marker.stat(follow_symlinks=False)):
                    return False
                phase = self.recovery_phase(lease)
                for name in ("lease.part", "result.json.part", "after.json.part"):
                    (self.path / name).unlink(missing_ok=True)
                if (self.path / "result.json").exists():
                    return self.reconcile()
                if self.work.is_dir():
                    self.preserve_incomplete(("cpp", "java"))
                    if not self.cleanup_channel():
                        return False
                    shutil.rmtree(self.work)
                store(self.path, "after.json", snapshot(self, "after"))
                store(self.path, "result.json", {"status": "interrupted", "reason": "interrupted",
                      "attempt_id": self.attempt_id, "generation": self.generation, "plan": self.plan_hash,
                      "last_phase": phase, "clean": True, "complete": False, "processes": {}, "agents": self.agents,
                      "recovery": {"owner": lease["owner"], "members": lease["members"], "boot_id": lease.get("boot_id")}})
                marker.unlink()
                return True
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            return False

    def execute(self, cancelled=lambda: False):
        if self.quarantined():
            raise Failure("quarantined")
        result = self.path / "result.json"
        if not result.exists():
            with self:
                self._run(cancelled)
        data = json.loads(result.read_bytes())
        if not self.accepts(data):
            raise Failure("stale_result")
        return data
