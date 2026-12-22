"""Network-free codec trials. Only the coordinator transfers the peer's encoded frame."""

import hashlib
import json
import select
import shutil
import statistics
import time

from .executor import LocalAttempt, store
from .passport import ROOT
from .peer import Failure, ProcessGroup, resources


EXECUTABLES = {"K01": "benchmark_codec", "K02": "benchmark_codec_pb",
               "K03": "benchmark_codec_msgpack", "K04": "benchmark_codec_cbor", "K05": "benchmark_codec_flatbuffers",
               "K06": "benchmark_codec_capnp", "K07": "benchmark_codec_binary"}
OPERATIONS = ("loop", "encode", "encode_reuse", "decode")
SCHEMAS = {"K02": "messages.proto", "K05": "messages.fbs", "K06": "messages.capnp", "K07": "binary-v1.json"}


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def accumulated(value, count):
    check = 0
    for _ in range(count):
        check = (31 * check + value) & 0xffffffffffffffff
    return str(check)


def summarize(rows, role, codec, frame, source):
    result = []
    operations = OPERATIONS + (("validate", "read_fields") if codec in ("K05", "K06") else ())
    if len(rows) != len(operations) * 10:
        raise Failure("observation_count")
    count = min(1024, max(8, 524288 // len(frame)))
    # The writers have already produced identical canonical bytes.
    token = len(frame) + frame[0] + frame[len(frame) // 2] + frame[-1]
    logical = json.loads(source)
    checks = {"decode": ord(logical["content_sha256"][0]), "validate": len(frame),
              "read_fields": int(logical["sequence"]) ^ (logical["payload_bytes"] << 32) ^ logical["actual_bytes"]}
    for operation in operations:
        samples = [row for row in rows if row["operation"] == operation]
        if [row["phase"] for row in samples] != ["cold"] + ["warm"] * 9:
            raise Failure("observation_phase")
        value = checks.get(operation, token)
        warm_check = accumulated(value, count)
        for index, sample in enumerate(samples):
            if (sample["codec"] != codec or sample["language"] != role or sample["encoded_bytes"] != len(frame)
                    or int(sample["elapsed_ns"]) < 0 or sample["objects"] != (count if index else 1)):
                raise Failure("observation_identity")
            if sample["check"] != (warm_check if index else str(value)):
                raise Failure("observation_checksum")
        warm = samples[1:]
        median = statistics.median(int(row["elapsed_ns"]) / row["objects"] for row in warm)
        allocations = [int(row["allocated_bytes"]) / row["objects"] for row in warm
                       if row["allocated_bytes"] is not None]
        if len(allocations) not in (0, 9) or any(value < 0 for value in allocations):
            raise Failure("observation_allocation")
        result.append(dict(language=role, operation=operation, cold_ns=samples[0]["elapsed_ns"],
                           ns_per_object=median, objects_per_second=1e9 / median if median else None,
                           allocated_bytes=statistics.median(allocations) if allocations else None,
                           encoded_bytes=len(frame), ratio_json=len(frame) / len(source)))
    return result


class CodecAttempt(LocalAttempt):
    def __init__(self, base, cpp, jar, manifest, repeat, generation):
        self.run = manifest["runs"][repeat]
        super().__init__(base, cpp, jar, attempt_id=self.run["attempt_id"], generation=generation, lease_s=120)
        self.codec = manifest["request"]["variants"][0]["adapter"]
        if self.codec not in EXECUTABLES or self.cpp.name != EXECUTABLES[self.codec]:
            raise Failure("unsupported_codec")
        self.plan = dict(adapter=self.codec, manifest=manifest, repeat=repeat, lease_s=self.lease)
        self.encoded = canonical(self.plan)
        self.plan_hash = sha(self.encoded)
        self.source = canonical(self.run["source"])
        self.frames = {}
        self.startup = {}

    def _notify(self, phase):
        self.phase = phase
        try:
            print(phase, flush=True)
        except BrokenPipeError as error:
            raise Failure("cancelled") from error

    def _execute(self, role, action, data, cancelled):
        directory = self.work / (role + "-" + action)
        directory.mkdir(mode=0o700)
        shutil.copy(self.path / "schema.json", directory)
        (directory / "source.json").write_bytes(self.source)
        (directory / "input.bin").write_bytes(data)
        arguments = [self.codec, action]
        if role == "java":
            arguments.insert(0, "codec")
        if cancelled():
            raise Failure("cancelled")
        start = time.monotonic_ns()
        artifact = self.jar if role == "java" else self.cpp
        peer = ProcessGroup(role, artifact, self.java, directory, arguments, self.lease)
        self.peers[directory.name] = peer
        self.track(directory.name, peer.pid)
        ready = None
        measured = None
        deadline = min(self.deadline, time.monotonic() + 30)
        while True:
            if cancelled():
                raise Failure("cancelled")
            if time.monotonic() >= deadline:
                raise Failure("lease_expired")
            waiting = ready is None or (action == "measure" and measured is None)
            if waiting:
                if select.select([peer.process.stdout], [], [], 0.05)[0]:
                    signal = peer.process.stdout.readline(16)
                    if signal == b"ready\n" and ready is None:
                        ready = time.monotonic_ns() - start
                    elif signal == b"measuring\n" and ready is not None:
                        measured = time.monotonic_ns() - start
                        if self.phase == "warming_up":
                            self._notify("measuring")
                    else:
                        raise Failure("agent_exit")
            elif peer.process.poll() is not None:
                break
            else:
                time.sleep(0.05)
            try:
                resources([peer], self.work)
            except Failure as error:
                if str(error) != "agent_exit" or peer.process.poll() is None:
                    raise
        if peer.process.returncode != 0:
            raise Failure("codec_rejected")
        origin = "source.json" if action == "encode" else ("java/frame.bin" if role == "cpp" else "cpp/frame.bin")
        self.events.append(dict(language=role, action=action, process=peer.pid, ready_ns=str(ready),
                                input_file=origin, input_sha256=sha(data),
                                duration_ns=str(time.monotonic_ns() - start)))
        if action == "measure":
            self.events[-1]["measuring_ns"] = str(measured)
            self.startup[role] = str(ready)
        with (directory / "output.bin").open("rb") as stream:
            result = stream.read(262145)
        if not 0 < len(result) <= 262144:
            raise Failure("codec_size")
        return result

    def _run(self, cancelled):
        manifest = self.plan["manifest"]
        if sha(self.source) != self.run["inputs_sha256"] or sha(canonical(manifest["plan"])) != manifest["plan_sha256"]:
            raise Failure("checksum")
        shutil.copy(ROOT / "contracts/benchmark/v1/schema.json", self.path)
        if self.codec in SCHEMAS:
            shutil.copy(ROOT / "contracts/benchmark/v1/codec" / SCHEMAS[self.codec], self.path)
        (self.path / "source.json").write_bytes(self.source)
        for role in ("cpp", "java"):
            frame = self._execute(role, "encode", self.source, cancelled)
            if self.codec == "K01" and frame != self.source:
                raise Failure("noncanonical_json")
            if self.frames and frame != self.frames["cpp"]:
                raise Failure("different_wire_form")
            self.frames[role] = frame
            (self.path / role).mkdir()
            (self.path / role / "frame.bin").write_bytes(frame)
        self._notify("warming_up")
        operations = []
        order = [("cpp", "java"), ("java", "cpp")]
        if self.plan["repeat"] % 2:
            order.reverse()
        for reader, writer in order:
            raw = self._execute(reader, "measure", self.frames[writer], cancelled)
            folder = self.path / reader
            (folder / "block-0.jsonl").write_bytes(raw)
            rows = [json.loads(row) for row in raw.splitlines()]
            operations.extend(summarize(rows, reader, self.codec, self.frames[reader], self.source))
            block = dict(name="block-0.jsonl", sha256=sha(raw), bytes=len(raw), rows=len(rows))
            store(folder, "index.json", dict(missing="0", blocks=[block], decoded_from=writer,
                                            source_sha256=sha(self.source), frame_sha256=sha(self.frames[reader]),
                                            peer_sha256=sha(self.frames[writer]), process_ready_ns=self.startup[reader]))
        self._notify("draining")
        self._notify("validating")
        source = self.run["source"]
        report = dict(valid=True, codec=self.codec, corpus=source["corpus"], payload_bytes=source["payload_bytes"],
                      operations=operations, process_ready_ns=self.startup)
        store(self.path, "report.json", report)
        store(self.path, "summary.json", dict(level="codec", adapter=self.codec, plan_sha256=manifest["plan_sha256"],
                                              inputs_sha256=sha(self.source), report=report))
        self.reason = "ok"
