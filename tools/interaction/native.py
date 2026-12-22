"""Isolate the native benchmark in one short-lived Java agent."""

import hashlib
import json
import shutil
import time

from check_native import analyze

from .executor import LocalAttempt, store
from .passport import ROOT, digest, verify_build
from .peer import Failure, Peer, resources


class NativeAttempt(LocalAttempt):
    def __init__(self, base, cpp, jar, manifest, repeat, generation, *, fixture=None, check_jni=False, notify=lambda phase: None, proof=None):
        run = manifest["runs"][repeat]
        super().__init__(base, cpp.resolve(), jar.resolve(), attempt_id=run["attempt_id"], generation=generation, lease_s=120)
        adapter = manifest["request"]["variants"][0]["adapter"]
        if adapter not in ("T08", "T09", "T11") or manifest["request"]["placement"] != "in_process":
            raise ValueError("native_placement")
        if fixture not in (None, "wrong_abi", "crash_fixture"):
            raise ValueError("fixture")
        name = "libbenchmark_native" + ("_" + fixture if fixture else "") + ".so"
        self.library = self.cpp.with_name(name)
        self.proof = proof
        expected = digest(self.library) if proof is None else proof.get("native_sha256")
        self.plan = dict(adapter=adapter, manifest=manifest, repeat=repeat, generation=generation, abi=1,
                         library_sha256=expected)
        if adapter == "T11":
            self.jna = self.jar.parent / "agent-libs/jna-5.19.1.jar"
            self.plan["jna_sha256"] = digest(self.jna) if proof is None else proof.get("jna_sha256")
        if fixture == "crash_fixture":
            self.plan["test_fault"] = "crash"
        self.encoded = json.dumps(self.plan, sort_keys=True, separators=(",", ":")).encode()
        self.plan_hash = hashlib.sha256(self.encoded).hexdigest()
        self.notify = notify
        self.check_jni = check_jni

    def prepare(self, cancelled=lambda: False):
        verify_build(self.proof, java_sha256=self.jar, native_sha256=self.library)
        if self.plan["adapter"] == "T11":
            verify_build(self.plan, jna_sha256=self.jna)
        location = self.work / "java"
        location.mkdir(mode=0o700)
        self._provision("java", location)
        shutil.copy(ROOT / "contracts/benchmark/v1/schema.json", location)
        library = location / "native.so"
        try:
            shutil.copyfile(self.library, library)
        except OSError as missing:
            raise Failure("build_unavailable") from missing
        if digest(library) != self.plan["library_sha256"]:
            raise Failure("build_changed")
        identity = [self.attempt_id, str(self.generation), self.plan_hash]
        agent = Peer("java", self.jar, self.java, location, identity, self.lease, self.idle, private=True, native_access=True, check_jni=self.check_jni)
        self.peers["java"] = agent
        self.track("java", agent.pid)
        agent.cancelled = cancelled
        agent.ready(min(self.deadline, time.monotonic() + 30), self.plan["adapter"])
        self._both("link", "ready", "0:" + self.nonce)
        self.phase = "ready"

    def _collect(self):
        source = self.work / "java"
        target = self.path / "java"
        target.mkdir(exist_ok=True)
        for item in (source / "index.json", *source.glob("block-*.jsonl")):
            if item.is_file():
                shutil.copy(item, target)

    def cleanup_channel(self):
        if self.reason != "ok":
            self.preserve_incomplete(("java",))
        return True

    def _run(self, cancelled):
        self.prepare(cancelled)
        self.start()
        self.notify("warming_up")
        while not cancelled():
            state = self.status()["java"]
            self.events[-1]["resources"] = resources(self.peers.values(), self.work)
            if state.startswith("failed"):
                raise Failure(state)
            if state in ("measuring", "draining", "complete") and self.phase == "warming_up":
                self.phase = "measuring"
                self.notify(self.phase)
            if state in ("draining", "complete") and self.phase == "measuring":
                self.phase = "draining"
                self.notify(self.phase)
            if state == "complete":
                break
            time.sleep(0.05)
        else:
            raise Failure("cancelled")
        self._both("drain", "drained")
        self._both("report", "written")
        self._both("stop", "stopped")
        self.phase = "validating"
        self.notify(self.phase)
        self._collect()
        try:
            report = analyze(self.path, self.plan, self.plan_hash)
        except ValueError as error:
            raise Failure("native_mismatch") from error
        store(self.path, "report.json", report)
        manifest = self.plan["manifest"]
        run = manifest["runs"][self.plan["repeat"]]
        store(self.path, "summary.json", dict(level="native", ack="local", adapter=self.plan["adapter"],
                                              inputs_sha256=run["inputs_sha256"], plan_sha256=manifest["plan_sha256"],
                                              report=report))
        self.stop("ok")
