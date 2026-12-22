"""Run one server-authorized manifest. EOF on the parent control channel cancels the lease."""

import ctypes
import json
import os
import select
import sys
import time
from pathlib import Path

from interaction.codecs import EXECUTABLES, CodecAttempt
from interaction.passport import ROOT
from interaction.native import NativeAttempt
from interaction.netem import probe as probe_network
from interaction.peer import Failure
from interaction.t01 import PollAttempt


class ManagedAttempt(PollAttempt):
    def notify(self, phase):
        if self.last != phase:
            self.last = phase
            try:
                print(phase, flush=True)
            except BrokenPipeError as error:
                raise Failure("cancelled") from error

    def start(self):
        super().start()
        self.last = None
        self.origin = time.monotonic()
        self.timing = self.plan["manifest"]["request"]["timing"]
        self.progress()

    def progress(self):
        if self.long_run and not self.network_origin_ns:
            self.notify("warming_up")
            return
        origin = self.network_origin_ns / 10**9 if self.long_run else self.origin
        elapsed = time.monotonic() - origin - self.timing["warmup_s"]
        if elapsed < 0:
            self.notify("warming_up")
        else:
            if self.last in (None, "warming_up"):
                self.notify("measuring")
            if elapsed >= self.timing["measure_s"]:
                self.notify("draining")

    def status(self):
        self.progress()
        # An operator on the stand can interrupt only this attempt's measured data path.
        trigger = self.path / "disconnect"
        if trigger.is_file():
            trigger.unlink()
            self.drop_data()
            if super().status()["java"] != "disconnected":
                raise Failure("disconnect_unproven")
            marker = self.path / "disconnected"
            marker.touch(exist_ok=False)
            try:
                until = min(self.deadline, time.monotonic() + self.idle)
                while time.monotonic() < until:
                    if cancelled():
                        raise Failure("cancelled")
                    super().status()
                    time.sleep(0.2)
                raise Failure("data_lost")
            finally:
                marker.unlink(missing_ok=True)
        states = super().status()
        now = time.monotonic()
        if self.long_run and now >= getattr(self, "next_heartbeat", 0):
            print("heartbeat", flush=True)
            self.next_heartbeat = now + 5
        if now >= getattr(self, "next_sample", 0) or states["cpp"] == "complete":
            self.next_sample = now + 1
            peer = self.peers["cpp"]
            peer.send("progress")
            sample = peer.receive(min(self.deadline, now + self.idle))
            if sample != getattr(self, "last_sample", None):
                print("counts", sample, flush=True)
                self.last_sample = sample
        return states

    def _collect(self):
        if self.last == "warming_up":
            self.notify("measuring")
        self.notify("draining")
        self.notify("validating")
        super()._collect()


def cancelled():
    return bool(select.select([sys.stdin], [], [], 0)[0])


def supervise(attempt):
    # Keep a process outside the measured coordinator to reap its children after a crash.
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(36, 1, 0, 0, 0) != 0:  # Linux PR_SET_CHILD_SUBREAPER
        return 2
    coordinator = os.fork()
    if coordinator == 0:
        return 0 if attempt.execute(cancelled)["clean"] else 1
    _, status = os.waitpid(coordinator, 0)
    exit_code = os.waitstatus_to_exitcode(status)
    until = time.monotonic() + 8
    while time.monotonic() < until:
        try:
            child, _ = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return exit_code if exit_code >= 0 else 128 - exit_code
        if not child:
            time.sleep(0.05)
    return 1


def main():
    build, output = map(Path, sys.argv[1:3])
    recovering = sys.argv[3:] == ["recover"]
    if output == Path("probe-network"):
        return 0 if probe_network(os.environ.get("KOHMAR_PARENT_NETNS")) else 1
    if output in (Path("probe"), Path("probe-pb"), Path("probe-grpc")):
        from interaction.nodes import probe
        binary = {"probe-pb": "benchmark_agent_pb", "probe-grpc": "benchmark_agent_grpc"}.get(str(output), "benchmark_agent")
        probe(build / binary, ROOT / "web/server/build/libs/benchmark-agent.jar")
        return 0
    job = json.loads(sys.stdin.buffer.readline(4194305))
    manifest = job["manifest"]
    jar = ROOT / "web/server/build/libs/benchmark-agent.jar"
    if manifest["request"]["level"] == "codec":
        adapter = manifest["request"]["variants"][0]["adapter"]
        attempt = CodecAttempt(output, build / EXECUTABLES[adapter], jar, manifest, job["ordinal"], job["generation"])
    elif manifest["request"]["variants"][0]["adapter"] in ("T08", "T09", "T11"):
        attempt = NativeAttempt(output, build / "benchmark_agent", jar, manifest, job["ordinal"], job["generation"],
                                notify=lambda phase: print(phase, flush=True), proof=job.get("proof"))
    else:
        attempt = ManagedAttempt(output, build / "benchmark_agent", jar, manifest=manifest, repeat=job["ordinal"],
                                 generation=job["generation"], proof=job.get("proof"),
                                 attempt_number=job.get("attempt_number", 1), coordinator_process=not recovering)
    if attempt.attempt_id != job["attempt"]:
        return 2
    if recovering:
        return 0 if attempt.recover_local() else 1
    if cancelled():
        return 2
    if isinstance(attempt, ManagedAttempt) and attempt.scenario == "S07" and manifest["request"]["fault_profile"] == "stop_coordinator_after":
        return supervise(attempt)
    result = attempt.execute(cancelled)
    return 0 if result["clean"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
