"""One real C++ -> Java mTLS polling attempt with an isolated, synthetic application handler."""

import gzip
import hashlib
import json
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile
import time
import uuid

from lab_credentials import issue_certificates

from .broker import Broker
from .endurance import (PILOT_LIMIT, RESEARCH_LIMIT, RESERVE, ResourceJournal, metrics as endurance_metrics,
                        profiles as duration_profiles)
from .executor import LocalAttempt, store
from .netem import NetworkFault
from .passport import ROOT, digest, kafka_runtime_artifacts, verify_build
from .rabbit import RabbitBroker
from .kafka import KafkaBroker
from .nats import NatsBroker
from .peer import JAVA_FLAGS, Failure, resources
from .scenarios import interrupt_participant

CONTRACT = ROOT / "contracts/benchmark/v1"


def study_tool(java, jar, directory, action, *, long_run=False):
    heap = ["-Xmx768m"] if long_run else []
    command = [java, *JAVA_FLAGS, *heap, "-cp", str(jar), "org.kohmar.web.experiment.infrastructure.benchmark.StudyTool", action]
    try:
        subprocess.run(command, cwd=directory, check=True, timeout=480 if long_run else 30, stdout=subprocess.DEVNULL,
                       env={"LANG": "C", "MALLOC_ARENA_MAX": "2", "PATH": "/usr/bin:/bin"})
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        raise Failure("study_" + action) from error


def read(directory, name):
    return json.loads((directory / name).read_bytes())


def rows(path):
    return [json.loads(line) for line in path.read_bytes().splitlines()]


def duration_trace(directory, protocol, direction):
    fields = ("request_bytes", "response_bytes", "snapshot", "uncompressed_bytes",
              "http", "client", "server", "client_port", "server_port", "cipher", "tls",
              "media", "route", "compression")
    if direction != "cpp_to_java" or protocol not in ("https", "wss"):
        raise Failure("duration_variant")
    requests = responses = count = previous = unmatched = 0
    with gzip.open(directory / "polls.jsonl.gz", "rt", encoding="utf-8") as polls, \
            gzip.open(directory / "handler.jsonl.gz", "rt", encoding="utf-8") as handlers:
        records = map(json.loads, handlers)
        handler = next(records, None)
        for poll in map(json.loads, polls):
            snapshot = int(poll["snapshot"])
            while handler is not None and int(handler["snapshot"]) < snapshot:
                unmatched += 1
                handler = next(records, None)
            matched = handler is not None and int(handler["snapshot"]) == snapshot
            if poll["acknowledged"] and (not matched or any(poll.get(key) != handler.get(key) for key in fields)):
                raise Failure("mismatch")
            if matched:
                handler = next(records, None)
            else:
                unmatched += 1
            if int(poll["sent_ns"]) < previous:
                raise Failure("trace_order")
            previous = int(poll["finished_ns"])
            requests += int(poll.get("request_bytes", "0"))
            responses += int(poll.get("response_bytes", "0"))
            count += 1
        if handler is not None:
            unmatched += 1 + sum(1 for _ in records)
    return count, int(count > 0), requests, responses, unmatched


UDS_ADAPTERS = ("T06", "T12")
LOCAL_IPC = (*UDS_ADAPTERS, "T07")
RPC_ADAPTERS = ("T05", "T13", "T17")
BROKER_ADAPTERS = ("T10", "T20", "T21", "T22")
STREAM_PROTOCOLS = {"T03": "wss", "T04": "wss", "T05": "grpc", "T06": "uds", "T07": "mmap", "T10": "mqtt",
                    "T12": "uds", "T13": "grpc", "T16": "tcp", "T17": "grpc", "T18": "zmq", "T19": "quic",
                    "T20": "rabbitmq", "T21": "kafka", "T22": "nats"}


class PollAttempt(LocalAttempt):
    def __init__(self, base, cpp, jar, profile="poll-v1", period=2000, *, repeat=0, rate=10, seconds=10,
                 warmup=2, drain=6, cooldown=1, command=False, direction="cpp_to_java", placement="same_host",
                 manifest=None, generation=1, fault="none", adapter="T01", controls=None, proof=None, qos=1, scenario=None,
                 resource_profile="smoke", scenario_fault="none", attempt_number=1, coordinator_process=False,
                 device_count=1, rate_basis="total", startup_s=None):
        if profile not in ("poll-v1", "controlled", "local", "long-poll", "sse-rest", "unary-reuse", "unary-cold", "rabbit-durable", "kafka-ordered", "nats-core", "nats-jetstream") or period not in (100, 500, 2000) or qos not in (0, 1, 2):
            raise ValueError("profile")
        if profile == "poll-v1" and period != 2000:
            raise ValueError("period")
        if scenario not in (None, "S01", "S02", "S03", "S04", "S05", "S06", "S07", "S08", "S09", "S10") or attempt_number not in (1, 2):
            raise ValueError("scenario")
        if manifest is not None:
            adapter = manifest["request"]["variants"][0]["adapter"]
        if adapter not in ("T01", "T02", "T14", "T15", *STREAM_PROTOCOLS):
            raise ValueError("adapter")
        if adapter == "T20":
            cpp = cpp.with_name("benchmark_agent_rabbit")
        elif adapter == "T21":
            cpp = cpp.with_name("benchmark_agent_kafka")
            kafka_jar = jar.with_name("benchmark-agent-kafka.jar")
            if (proof is None and kafka_jar.is_file()) or (proof and "kafka_agent_sha256" in proof):
                jar = kafka_jar
        elif adapter == "T22":
            cpp = cpp.with_name("benchmark_agent_nats")
        elif adapter in ("T18", "T19"):
            cpp = cpp.with_name("benchmark_agent_zmq" if adapter == "T18" else "benchmark_agent_quic")
        elif adapter in RPC_ADAPTERS:
            cpp = cpp.with_name("benchmark_agent_grpc")
        elif adapter in ("T02", "T04", "T06", "T07", "T10", "T16"):
            cpp = cpp.with_name("benchmark_agent_mqtt" if adapter == "T10" else "benchmark_agent_pb")
        self.duration_profile = (manifest or {}).get("request", {}).get("scenario", {}).get("duration_profile", "pilot")
        self.long_run = self.duration_profile in ("24h", "72h")
        if self.long_run and (adapter, manifest["request"]["variants"][0]["profile"]) not in (
                ("T01", "poll-v1"), ("T03", "controlled")):
            raise Failure("duration_variant")
        deadline = manifest["plan"]["settings"]["quotas"]["deadline_s"] if self.long_run else 120
        super().__init__(base, cpp.resolve(), jar.resolve(), lease_s=deadline, generation=generation, long_run=self.long_run)
        if manifest is None:
            with tempfile.TemporaryDirectory() as work:
                directory = Path(work)
                request = read(CONTRACT, "request.json")
                settings = read(CONTRACT, "profile.json")
                if startup_s is not None:
                    settings["quotas"]["startup_s"] = startup_s
                request["resource_profile"] = settings["resource_profile"] = resource_profile
                request["placement"] = placement
                if adapter in (*LOCAL_IPC, "T13"):
                    profile = "local"
                if adapter == "T17" and profile not in ("unary-reuse", "unary-cold"):
                    profile = "unary-reuse"
                if adapter in ("T18", "T19"):
                    profile = "controlled"
                if adapter == "T20":
                    profile = "rabbit-durable"
                if adapter == "T21":
                    profile = "kafka-ordered"
                if adapter == "T22" and profile not in ("nats-core", "nats-jetstream"):
                    profile = "nats-core"
                if adapter == "T10":
                    profile = f"mqtt-qos{qos}"
                if adapter in ("T14", "T15"):
                    profile = "long-poll" if adapter == "T14" else "sse-rest"
                request["variants"][0].update(adapter=adapter, profile=profile,
                                              codec="protobuf" if adapter in ("T02", "T04", "T06", "T07", "T16", "T18", "T19", *BROKER_ADAPTERS, *RPC_ADAPTERS) else "json")
                request["timing"].update(warmup_s=warmup, measure_s=seconds, drain_s=drain, cooldown_s=cooldown)
                request["workload"]["rate_per_second"] = [rate]
                if direction == "java_to_cpp":
                    request["workload"]["corpus"] = "command"
                request["workload"]["direction"] = direction
                if scenario:
                    request["scenario"] = {"id": scenario, "version": 1}
                if scenario == "S01":
                    request["workload"].update(corpus="empty", payload_bytes=[0], rate_per_second=[0])
                if scenario in ("S02", "S06"):
                    request["workload"]["corpus"] = "snapshot"
                if scenario in ("S04", "S05"):
                    request["workload"].update(direction="java_to_cpp", corpus="command")
                if scenario in ("S04", "S05", "S07", "S08"):
                    request["fault_profile"] = scenario_fault
                if scenario_fault == "network_rate":
                    request["workload"]["payload_bytes"] = [5000]
                if scenario == "S09":
                    request["workload"].update(devices=[device_count], rate_basis=rate_basis)
                if scenario == "S10":
                    request["scenario"]["duration_profile"] = "pilot"
                settings["transport"]["poll_ms"] = period
                if adapter in STREAM_PROTOCOLS:
                    settings["transport"].update(protocol=STREAM_PROTOCOLS[adapter], method="stream", poll_ms=0, batch_limit=1,
                                                 initial_poll="none", missed_tick="none")
                if adapter == "T17":
                    settings["transport"].update(method="unary", connection="cold" if profile == "unary-cold" else "reuse")
                if adapter in ("T19", "T20", "T21", "T22"):
                    settings["transport"]["security"] = "mtls13"
                if adapter == "T22":
                    settings["transport"]["nats_delivery"] = profile.removeprefix("nats-")
                if adapter == "T18":
                    settings["transport"].update(security="curve", key_profile="curve-fixture")
                    del settings["transport"]["certificate_profile"]
                if adapter in LOCAL_IPC:
                    settings["transport"]["security"] = "same_uid"
                    del settings["transport"]["certificate_profile"]
                if adapter == "T07":
                    settings["transport"].update(ring_abi=1, slot_capacity=8)
                if adapter == "T10":
                    settings["transport"]["mqtt_qos"] = qos
                if adapter in ("T14", "T15"):
                    commands = request["workload"]["direction"] == "java_to_cpp"
                    settings["transport"].update(poll_ms=0 if commands else 500, missed_tick="none" if commands else "skip")
                    settings["transport"].update({"hold_ms": 750} if adapter == "T14" else {"notification": "sse"})
                if controls:
                    if adapter in STREAM_PROTOCOLS or profile != "controlled" or set(controls) - {"compression", "connection", "security"}:
                        raise ValueError("controls")
                    settings["transport"].update(controls)
                store(directory, "profile.json", settings)
                store(directory, "request.json", request)
                shutil.copy(CONTRACT / "schema.json", directory)
                study_tool(self.java, self.jar, directory, "prepare")
                manifest = read(directory, "manifest.json")
        self.attempt_id = manifest["runs"][repeat]["attempt_id"]
        parsed = uuid.UUID(self.attempt_id)
        if str(parsed) != self.attempt_id or parsed.version != 7:
            raise ValueError("identity")
        self.path = base / self.attempt_id
        self.work = self.path / "work"
        self.scenario = manifest["request"].get("scenario", {}).get("id")
        self.drop_peer_caps = self.scenario == "S08"
        self.coordinator_process = coordinator_process
        self.network = None
        self.network_origin_ns = 0
        self.network_saved = False
        self.resource_journal = None
        self.last_confirmation = (0, 0)
        if self.scenario == "S08":
            details = next(item for item in read(CONTRACT, "scenarios.json")["scenarios"] if item["id"] == "S08")
            request = manifest["request"]
            self.network = NetworkFault(self.path, details, request["fault_profile"], request["workload"]["seed"],
                                        request["timing"]["warmup_s"])
        self.plan = dict(adapter=adapter, manifest=manifest, repeat=repeat, command=command or self.scenario == "S06",
                         lease_s=self.lease)
        if self.scenario == "S07":
            self.plan["attempt_number"] = attempt_number
        self.broker = None
        self.broker_report = None
        if adapter in (*LOCAL_IPC, *BROKER_ADAPTERS):
            self.plan["generation"] = generation
        if adapter in (*LOCAL_IPC, *BROKER_ADAPTERS, "T13", "T18", "T19"):
            if manifest["request"]["placement"] != "same_host":
                raise ValueError("placement")
        self.proof = proof
        self.ring_library = self.cpp.with_name("libbenchmark_ipc_ring.so")
        if adapter == "T07":
            self.plan["ring_sha256"] = digest(self.ring_library) if proof is None else proof.get("ring_sha256")
        if fault not in ("none", "before", "after", "slow", "slow_reader", "deadline", "discard_command_result", "split_reply", "missing_route", "redeliver"):
            raise ValueError("fault")
        required_adapter = {"split_reply": "T16", "missing_route": "T18", "redeliver": "T20"}.get(fault)
        if required_adapter is not None and adapter != required_adapter:
            raise ValueError("fault_adapter")
        if fault == "discard_command_result" and (adapter != "T10" or manifest["request"]["workload"]["direction"] != "java_to_cpp"):
            raise ValueError("fault_direction")
        if fault != "none":
            self.plan["test_fault"] = fault
        self.encoded = json.dumps(self.plan, sort_keys=True, separators=(",", ":")).encode()
        self.plan_hash = hashlib.sha256(self.encoded).hexdigest()

    def __enter__(self):
        super().__enter__()
        if self.scenario == "S10":
            self.resource_journal = ResourceJournal(self.path, duration_profiles()[self.duration_profile]["block_rows"],
                                                    RESEARCH_LIMIT if self.long_run else PILOT_LIMIT)
        return self

    def recovery_phase(self, lease):
        request = self.plan["manifest"]["request"]
        if (self.scenario != "S07" or request["fault_profile"] != "stop_coordinator_after"
                or not (self.path / "fault.json").exists()):
            return super().recovery_phase(lease)
        fault = read(self.path, "fault.json")
        roles = {"cpp", "java", "broker"} if self.plan["adapter"] in BROKER_ADAPTERS else {"cpp", "java"}
        if (fault["target"] != "coordinator" or fault["confirmed"] <= 0 or fault["attempt_id"] != self.attempt_id
                or fault["generation"] != self.generation or set(lease["members"]) != roles):
            raise ValueError("coordinator_proof")
        return "measuring"

    def _provision(self, role, directory):
        super()._provision(role, directory)
        shutil.copy(CONTRACT / "schema.json", directory)
        if self.plan["adapter"] in LOCAL_IPC:
            return
        if self.plan["adapter"] == "T18":
            for name in ("router.pub", "dealer.pub", "dealer.key" if role == "cpp" else "router.key"):
                shutil.copy(self.work / "curve" / name, directory)
            return
        credentials = self.work / "tls"
        if self.plan["adapter"] == "T19":
            names = ("ca.pem", "device.pem", "device.key") if role == "cpp" else ("ca.pem", "server.pem", "server.key")
            for name in names:
                shutil.copy(credentials / name, directory)
            if role == "java":
                shutil.copyfile(self.cpp.with_name("libkohmar_quic.so"), directory / "quic.so")
            return
        if self.plan["adapter"] == "T21":
            for name in ("ca.pem", role + ".pem", role + ".key"):
                shutil.copyfile(credentials / name, directory / name)
            if role == "java":
                (directory / "kafka-port").write_text(str(self.broker.port))
            return
        if self.plan["adapter"] in ("T10", "T20", "T22"):
            shutil.copyfile(credentials / "ca.pem", directory / "ca.pem")
            if role == "cpp":
                for name in ("cpp.pem", "cpp.key"):
                    shutil.copyfile(credentials / name, directory / name)
            else:
                shutil.copyfile(credentials / "java.p12", directory / "server.p12")
                shutil.copyfile(credentials / "server.ssl.key-store-password", directory / "server.ssl.key-store-password")
                location = {"T20": "rabbit-port", "T22": "nats-port", "T10": "mqtt-port"}[self.plan["adapter"]]
                (directory / location).write_text(str(self.broker.port))
            if self.plan["adapter"] == "T20":
                shutil.copy(credentials / "rabbit-password", directory)
            return
        names = ["ca.pem", "device.pem"]
        names.extend(["server.p12", "server.ssl.key-store-password"] if role == "java" else ["device.key"])
        for name in names:
            shutil.copy(credentials / name, directory)

    def prepare(self, cancelled=lambda: False):
        if self.plan["adapter"] in ("T14", "T15", "T16", "T17", "T18", "T19"):
            verify_build(self.proof, java_sha256=self.jar, **{self.plan["adapter"] + "_sha256": self.cpp})
        if self.plan["adapter"] in ("T16", "T17", "T18", "T19", "T20", "T21", "T22"):
            verify_build(self.proof, messages_sha256=CONTRACT / "codec/messages.proto",
                         transport_sha256=CONTRACT / "codec/transport.proto")
        if self.plan["adapter"] == "T17":
            verify_build(self.proof, service_unary_sha256=CONTRACT / "codec/service_unary.proto")
        if self.plan["adapter"] == "T19":
            verify_build(self.proof, quic_sha256=self.cpp.with_name("libkohmar_quic.so"))
        if self.plan["adapter"] == "T18":
            verify_build(self.proof, **{name: self.jar.parent / "agent-libs" / name
                                        for name in ("jeromq-0.6.0.jar", "jnacl-1.0.0.jar")})
        if self.resource_journal is not None:
            manifest = self.plan["manifest"]
            events = int(manifest["runs"][self.plan["repeat"]]["count"])
            journal_limit = RESEARCH_LIMIT if self.long_run else PILOT_LIMIT
            if self.long_run:
                duration = duration_profiles()[self.duration_profile]
                load = manifest["request"]["workload"]
                if (manifest["request"]["timing"]["measure_s"] != duration["seconds"]
                        or load["rate_per_second"][0] > duration["max_rate"]
                        or load["payload_bytes"][0] > duration["max_payload_bytes"]):
                    raise Failure("duration_workload")
            if shutil.disk_usage(self.work).free < RESERVE + journal_limit + 4096 * events:
                raise Failure("disk_limit")
        if self.network is not None:
            self.network.prepare()
        if self.plan["adapter"] in (*LOCAL_IPC, "T13"):
            adapter = self.plan["adapter"]
            verify_build(self.proof, java_sha256=self.jar, **{adapter + "_sha256": self.cpp})
            channel = self.work / ("ipc.ring" if adapter == "T07" else "ipc.sock")
            if self._channel_identity(channel) is not None:
                raise Failure("ring_occupied" if adapter == "T07" else "socket_occupied")
            if adapter == "T07":
                target = self.work / "ipc-ring.so"
                try:
                    shutil.copyfile(self.ring_library, target)
                except OSError as missing:
                    raise Failure("build_unavailable") from missing
                if digest(target) != self.plan["ring_sha256"]:
                    raise Failure("build_changed")
                if not self.ring("create"):
                    raise Failure("ring_create")
                identity = self._channel_identity(channel)
                if identity is None:
                    raise Failure("ring_missing")
                (self.work / "ring-owner").write_text(identity)
            if adapter != "T13":
                super().prepare(cancelled)
                return
        if self.plan["adapter"] == "T18":
            credentials = self.work / "curve"
            credentials.mkdir(mode=0o700)
            try:
                subprocess.run([self.cpp, "keys", credentials], check=True, timeout=5, umask=0o077)
            except (OSError, subprocess.SubprocessError) as failure:
                raise Failure("curve_credentials") from failure
            super().prepare(cancelled)
            return
        credentials = self.work / "tls"
        credentials.mkdir(mode=0o700)
        (credentials / "server.ssl.key-store-password").write_text(secrets.token_hex(18))
        if self.plan["adapter"] == "T21":
            runtime = self.cpp.with_name("kafka-runtime")
            server = runtime / "libs/kafka_2.13-4.2.0.jar"
            if not server.is_file():
                raise Failure("broker_unavailable")
            artifacts = kafka_runtime_artifacts(runtime)
            if self.proof is not None and {key for key in self.proof if key.startswith("kafka_runtime/")} != artifacts.keys():
                raise Failure("build_changed")
            java_proof = "kafka_agent_sha256" if self.jar.name == "benchmark-agent-kafka.jar" else "java_sha256"
            verify_build(self.proof, T21_sha256=self.cpp,
                         kafka_sha256=ROOT / "tools/interaction/kafka.py", **artifacts,
                         **{java_proof: self.jar},
                         **{name: self.jar.parent / "agent-libs" / name
                            for name in ("kafka-clients-4.2.0.jar", "slf4j-api-2.0.17.jar")})
            issue_certificates(credentials, ["cpp", "java"], days=1, server_localhost=True, server_client_usage=True)
            study = self.plan["manifest"]["study_id"]
            topic = f"kohmar.{study}.{self.attempt_id}.{self.generation}"
            self.broker = KafkaBroker(runtime, credentials, topic, self.java, drop_caps=self.drop_peer_caps)
            startup = self.plan["manifest"]["plan"]["settings"]["quotas"]["startup_s"]
            self.broker.start(max(0, min(startup, self.deadline - time.monotonic())))
            self.track("broker", self.broker.pid)
            super().prepare(cancelled)
            return
        if self.plan["adapter"] in ("T10", "T20", "T22"):
            rabbit = self.plan["adapter"] == "T20"
            nats = self.plan["adapter"] == "T22"
            runtime = self.cpp.with_name("rabbit-runtime")
            executable = self.cpp.with_name("mqtt-broker")
            if rabbit:
                launcher = runtime / "rabbitmq/sbin/rabbitmq-server"
                verify_build(self.proof, java_sha256=self.jar, T20_sha256=self.cpp, rabbit_sha256=launcher,
                             rabbit_beam_sha256=runtime / "erlang/erts-15.2.7/bin/beam.smp",
                             **{name: self.jar.parent / "agent-libs" / name
                                for name in ("amqp-client-5.39.0.jar", "slf4j-api-2.0.17.jar")})
            elif nats:
                launcher = self.cpp.with_name("nats-runtime") / "bin/nats-server"
                verify_build(self.proof, java_sha256=self.jar, T22_sha256=self.cpp, nats_sha256=launcher,
                             **{name: self.jar.parent / "agent-libs" / name
                                for name in ("jnats-2.27.0.jar", "bcprov-lts8on-2.73.13.jar")})
            else:
                launcher = executable
                verify_build(self.proof, java_sha256=self.jar, T10_sha256=self.cpp, broker_sha256=executable,
                             **{"paho-mqtt.jar": self.jar.parent / "agent-libs/paho-mqtt.jar"})
            if not launcher.is_file():
                raise Failure("broker_unavailable")
            issue_certificates(credentials, ["cpp", "java"], days=1, server_localhost=rabbit or nats)
            with open(credentials / "broker-identity.log", "wb") as log:
                subprocess.run(["openssl", "pkcs12", "-export", "-inkey", "java.key", "-in", "java.pem",
                                "-certfile", "ca.pem", "-out", "java.p12", "-passout",
                                "file:server.ssl.key-store-password"], cwd=credentials, check=True,
                               stdout=log, stderr=subprocess.STDOUT, timeout=5)
            study = self.plan["manifest"]["study_id"]
            if rabbit:
                topic = f"kohmar.{study}.{self.attempt_id}.{self.generation}"
                self.broker = RabbitBroker(runtime, credentials, topic, drop_caps=self.drop_peer_caps)
            elif nats:
                delivery = self.plan["manifest"]["plan"]["settings"]["transport"]["nats_delivery"]
                topic = f"kohmar.{study}.{self.attempt_id}.{self.generation}"
                self.broker = NatsBroker(launcher, credentials, topic, delivery == "jetstream", drop_caps=self.drop_peer_caps)
            else:
                topic = f"kohmar/{study}/{self.attempt_id}/{self.generation}"
                self.broker = Broker(executable, credentials, topic, drop_caps=self.drop_peer_caps)
            if self.network is None:
                self.broker.start()
            else:
                startup = self.plan["manifest"]["plan"]["settings"]["quotas"]["startup_s"]
                self.broker.start(max(0, min(startup, self.deadline - time.monotonic())))
            self.track("broker", self.broker.pid)
            super().prepare(cancelled)
            return
        if self.plan["manifest"]["request"]["placement"] == "two_hosts":
            from .nodes import probe
            self.nodes = probe(self.cpp, self.jar)
        host = self.nodes["java"]["ip"] if self.nodes else "127.0.0.1"
        issue_certificates(credentials, ["device"], days=5 if self.long_run else 1, server_ip=host)
        super().prepare(cancelled)

    def ring(self, operation):
        try:
            result = subprocess.run([str(self.cpp), "ring", operation, str(self.generation)], cwd=self.work,
                                    timeout=5, capture_output=True, check=False)
            return result.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            return False

    def cleanup_channel(self):
        adapter = self.plan["adapter"]
        network_clean = self.finish_network()
        if self.resource_journal is not None and self.reason != "disk_limit":
            try:
                self.resource_journal.flush()
            except (OSError, Failure):
                self.reason = "disk_limit"
        if (self.long_run or (self.scenario == "S07" and adapter not in (*LOCAL_IPC, *BROKER_ADAPTERS, "T13"))) and self.reason != "ok":
            self.preserve_incomplete(("cpp", "java"))
        if adapter in BROKER_ADAPTERS:
            if self.reason != "ok":
                self.preserve_incomplete(("cpp", "java"))
            broker_clean = self._stop_broker() if self.broker is not None else Broker.cleaned(self.work / "tls")
            return broker_clean and network_clean
        if adapter not in (*LOCAL_IPC, "T13"):
            return network_clean
        if self.reason != "ok":
            self.preserve_incomplete(("cpp", "java"))
        channel = self.work / ("ipc.ring" if adapter == "T07" else "ipc.sock")
        owner = self.work / ("ring-owner" if adapter == "T07" else "java/uds-owner")
        try:
            identity = self._channel_identity(channel)
            if identity is None:
                return True
            if not owner.is_symlink() and owner.is_file() and owner.read_text() == identity:
                if adapter == "T07":
                    return self.ring("destroy")
                channel.unlink()
                return True
        except OSError:
            return False
        self.agents.setdefault("java", {})["channel_error"] = (
            self.reason if self.reason in ("socket_occupied", "ring_occupied") else "channel_owner_unverified")
        return False

    def _stop_broker(self):
        clean = self.broker.stop()
        if not (self.path / "broker.json").exists():
            store(self.path, "broker.json", (self.broker_report or self.broker.report()) | {"clean": clean})
        return clean

    @staticmethod
    def _channel_identity(path):
        try:
            info = path.lstat()
        except FileNotFoundError:
            return None
        return f"{info.st_dev} {info.st_ino}"

    def _collect(self):
        for role in ("cpp", "java"):
            source = self.work / role
            target = self.path / role
            target.mkdir()
            for item in [source / "index.json", *source.glob("block-*.jsonl")]:
                shutil.copy(item, target)
            self.agents[role] = {"resolution_ns": self.peers[role].resolution, "plan": self.plan_hash}
        for role, name in (("cpp", "sender.json"), ("cpp", "polls.jsonl"), ("java", "handler.jsonl")):
            source = self.work / role / name
            if self.long_run and name.endswith(".jsonl"):
                with source.open("rb") as data, gzip.open(self.path / (name + ".gz"), "wb", compresslevel=3) as compressed:
                    shutil.copyfileobj(data, compressed, length=1 << 20)
            else:
                shutil.copy(source, self.path)
        shutil.copy(CONTRACT / "schema.json", self.path)
        if self.plan["adapter"] in ("T02", "T04", "T06", "T07", "T16", "T18", "T19", *BROKER_ADAPTERS, *RPC_ADAPTERS):
            for name in ("messages.proto", "transport.proto"):
                shutil.copy(CONTRACT / "codec" / name, self.path)
        if self.plan["adapter"] in RPC_ADAPTERS:
            if self.plan["adapter"] == "T17":
                shutil.copy(CONTRACT / "codec/service_unary.proto", self.path / "unary.proto")
            else:
                shutil.copy(CONTRACT / "codec/service.proto", self.path)
        self.phase = "validating"
        study_tool(self.java, self.jar, self.path, "analyze", long_run=self.long_run)
        report = read(self.path, "report.json")
        if self.long_run:
            self.collect_duration(report)
            return
        polls = rows(self.path / "polls.jsonl")
        handlers = rows(self.path / "handler.jsonl")
        all_handlers = handlers
        if self.plan["adapter"] == "T15":
            notifications, publications = ([row for row in records if row.get("channel") == "sse"] for records in (polls, handlers))
            polls, handlers = ([row for row in records if row.get("channel") != "sse"] for records in (polls, handlers))
        sender = read(self.path, "sender.json")
        manifest = self.plan["manifest"]
        run = manifest["runs"][self.plan["repeat"]]
        settings = manifest["plan"]["settings"]["transport"]
        direction = manifest["request"]["workload"]["direction"]
        if direction == "java_to_cpp":
            sender.update(read(self.work / "java", "commands.json"))
        local = settings["protocol"] in ("uds", "mmap")
        fields = ("request_bytes", "response_bytes", "snapshot", "uncompressed_bytes")
        fields += (("request_frame_bytes", "response_frame_bytes", "protocol", "attempt_id", "generation", "session")
                   if local else ("http", "client", "server", "client_port", "server_port", "cipher", "tls",
                                  "media", "route", "compression"))
        if self.plan["adapter"] == "T16":
            fields = ("request_bytes", "response_bytes", "request_frame_bytes", "response_frame_bytes", "snapshot", "protocol",
                      "framing", "session", "tls", "cipher", "client", "server", "client_port", "server_port", "request_sha256", "response_sha256")
        if self.plan["adapter"] == "T19":
            fields = ("request_bytes", "response_bytes", "request_frame_bytes", "response_frame_bytes", "snapshot",
                      "protocol", "security", "lane", "session", "resumed", "stream_id", "request_sha256", "response_sha256")
        if self.plan["adapter"] == "T18":
            fields = ("request_bytes", "response_bytes", "request_frame_bytes", "response_frame_bytes", "snapshot",
                      "protocol", "security", "mode", "routing_id", "request_sha256", "response_sha256")
        if self.plan["adapter"] == "T17":
            fields += ("transport_id", "session")
        if self.plan["adapter"] == "T13":
            fields += ("socket_family", "socket_path", "socket_driver")
        if self.plan["adapter"] == "T14":
            fields += ("poll_budget_ms", "poll_wait_ns", "poll_outcome")
        if settings["protocol"] == "mmap":
            fields += ("request_publication", "response_publication")
        if settings["protocol"] == "rabbitmq":
            fields = ("request_bytes", "response_bytes", "snapshot", "protocol", "security", "exchange",
                      "request_route", "response_route", "request_sha256", "response_sha256")
        if settings["protocol"] == "kafka":
            fields = ("request_bytes", "response_bytes", "snapshot", "protocol", "security", "key", "partition",
                      "request_topic", "response_topic", "request_offset", "response_offset", "request_sha256", "response_sha256")
        if settings["protocol"] == "nats":
            fields = ("request_bytes", "response_bytes", "snapshot", "protocol", "security", "request_subject",
                      "response_subject", "request_sha256", "response_sha256", "jetstream", "request_stream_sequence",
                      "response_stream_sequence")
        if settings["protocol"] == "mqtt":
            fields = ("request_bytes", "response_bytes", "snapshot", "protocol", "mqtt_qos", "request_topic", "response_topic")
        by_id = {h["snapshot"]: h for h in handlers}
        matched = len(polls) == len(by_id) == len(handlers) and all(
            all(p.get(k) == by_id.get(p["snapshot"], {}).get(k) for k in fields) for p in polls)
        if self.nodes:
            matched &= all(p.get("client") == self.nodes["cpp"]["ip"] and p.get("server") == self.nodes["java"]["ip"]
                           for p in polls)
        boundaries = [(int(tick[key]), change) for tick in polls
                      for key, change in (("sent_ns", 1), ("finished_ns", -1))]
        active = peak = 0
        for _, change in sorted(boundaries):
            active += change
            peak = max(active, peak)
        summary = dict(sender, direction=direction, adapter=self.plan["adapter"], kind="agents-mtls", level="transport", ack="handler",
                       profile=manifest["request"]["variants"][0]["profile"], poll_ms=settings["poll_ms"],
                       http_requests=len(polls), max_in_flight=peak, bytes_match=matched, report=report,
                       request_bytes=str(sum(int(p.get("request_bytes", "0")) for p in polls)),
                       response_bytes=str(sum(int(p.get("response_bytes", "0")) for p in polls)),
                       plan_sha256=manifest["plan_sha256"], synthetic_handler=True)
        if settings["protocol"] in ("wss", "grpc", "uds", "mmap", "mqtt", "tcp", "zmq", "quic", "rabbitmq", "kafka", "nats"):
            summary.update(protocol=settings["protocol"], messages=summary.pop("http_requests"), stream_errors=summary.pop("http_errors"))
        if local or settings["protocol"] in ("tcp", "zmq", "quic"):
            summary.update(kind="agents-" + settings["protocol"], security=settings["security"],
                           request_frame_bytes=str(sum(int(p.get("request_frame_bytes", "0")) for p in polls)),
                           response_frame_bytes=str(sum(int(p.get("response_frame_bytes", "0")) for p in polls)))
        if settings["protocol"] == "mmap":
            summary.update(ring_peak={side: max((p.get("ring_peak", 0) for p in records), default=0)
                                      for side, records in (("cpp", polls), ("java", handlers))},
                           copy_bytes={side: str(sum(int(p.get("copy_bytes", 0)) for p in records))
                                       for side, records in (("cpp", polls), ("java", handlers))},
                           slot_capacity=settings["slot_capacity"], ring_abi=settings["ring_abi"])
        if settings["protocol"] == "mqtt":
            from check_transport import broker_metrics
            summary["broker"] = broker_metrics(settings["mqtt_qos"], polls, handlers, self.broker.report())
        if settings["protocol"] == "rabbitmq":
            from check_transport import rabbit_metrics
            self.broker_report = self.broker.report()
            summary["broker"] = rabbit_metrics(polls, handlers, self.broker_report)
        if settings["protocol"] == "nats":
            from check_transport import nats_metrics
            self.broker_report = self.broker.report()
            summary["broker"] = nats_metrics(polls, handlers, self.broker_report)
        if settings["protocol"] == "kafka":
            from check_transport import kafka_metrics
            self.broker_report = self.broker.report()
            summary["broker"] = kafka_metrics(polls, handlers, self.broker_report)
        if settings["protocol"] == "quic":
            from check_transport import quic_metrics
            summary["quic"] = quic_metrics(polls)
        if self.plan["adapter"] == "T14":
            from check_transport import long_poll_metrics
            summary["long_poll"] = long_poll_metrics(polls, settings["hold_ms"])
        if self.plan["adapter"] == "T15":
            from check_transport import sse_metrics
            summary["sse"] = sse_metrics(notifications, publications, polls, handlers)
        if manifest["request"].get("scenario", {}).get("id") == "S01":
            from check_transport import idle_metrics
            processes = {role: peer.pid for role, peer in self.peers.items()}
            summary["idle"] = idle_metrics(polls, self.events, processes)
        scenario = manifest["request"].get("scenario", {}).get("id")
        if scenario in ("S03", "S06"):
            from check_transport import burst_metrics, mixed_metrics
            blocks = read(self.path / "cpp", "index.json")["blocks"]
            sends = [row for block in blocks for row in rows(self.path / "cpp" / block["name"])]
            rate, = manifest["request"]["workload"]["rate_per_second"]
            summary["burst"] = burst_metrics(polls, sends, rate, int(run["count"]), manifest["request"]["timing"]["measure_s"])
            if scenario == "S06":
                receiver_index = read(self.path / "java", "index.json")["blocks"]
                receipts = [row for block in receiver_index for row in rows(self.path / "java" / block["name"])]
                summary["mixed"] = mixed_metrics(sends, receipts, all_handlers)
        if self.network is not None:
            from check_transport import network_metrics
            try:
                summary["network"] = network_metrics(read(self.path, "network.json"), polls, manifest)
            except ValueError as incomplete:
                raise Failure("network_effect_unproven") from incomplete
        if scenario == "S09":
            from check_transport import scale_metrics
            blocks = {role: read(self.path / role, "index.json")["blocks"] for role in ("cpp", "java")}
            sends, receipts = ([row for block in blocks[role] for row in rows(self.path / role / block["name"])]
                               for role in ("cpp", "java"))
            summary["scale"] = scale_metrics(sends, receipts, polls, self.events, self.peers["cpp"].pid,
                                             manifest["request"]["workload"])
        if scenario == "S10":
            summary["endurance"] = endurance_metrics(self.path)
        store(self.path, "summary.json", summary)
        if not matched or not report["valid"] or sender["http_errors"] or run["inputs_sha256"] != sender["inputs_sha256"]:
            raise Failure("mismatch")
        if settings["method"] in ("stream", "unary") and not sender["stream_closed"]:
            raise Failure("stream_close")
        if self.plan["command"] and not (sender["commands"] == 1 and any(h["applied"] for h in handlers)):
            raise Failure("command")

    def collect_duration(self, report):
        manifest = self.plan["manifest"]
        run = manifest["runs"][self.plan["repeat"]]
        protocol = manifest["plan"]["settings"]["transport"]["protocol"]
        direction = manifest["request"]["workload"]["direction"]
        count, peak, request_bytes, response_bytes, unmatched = duration_trace(self.path, protocol, direction)
        sender = read(self.path, "sender.json")
        if (not report["valid"] or run["inputs_sha256"] != sender["inputs_sha256"]
                or (protocol == "wss" and not sender["stream_closed"])):
            raise Failure("mismatch")
        sample = endurance_metrics(self.path, self.duration_profile)
        sample["observed_ns"] = self.duration_elapsed_ns
        if sample["observed_ns"] < manifest["request"]["timing"]["measure_s"] * 10**9:
            raise Failure("duration_incomplete")
        summary = dict(sender, direction=direction, adapter=self.plan["adapter"], kind="agents-mtls", level="transport",
                       ack="handler", profile=manifest["request"]["variants"][0]["profile"],
                       poll_ms=manifest["plan"]["settings"]["transport"]["poll_ms"], max_in_flight=peak,
                       http_requests=count, request_bytes=str(request_bytes), response_bytes=str(response_bytes),
                       bytes_match=unmatched == 0, trace_unmatched=unmatched, report=report,
                       plan_sha256=manifest["plan_sha256"], synthetic_handler=True,
                       endurance=sample, trace_format="gzip-jsonl")
        if protocol == "wss":
            summary.update(protocol=protocol, messages=summary.pop("http_requests"), stream_errors=summary.pop("http_errors"))
        store(self.path, "summary.json", summary)

    def finish_network(self):
        if self.network is None or self.network_saved:
            return True
        try:
            self.network_saved = self.network.finish(self.network_origin_ns)
        except (Failure, OSError):
            return False
        return self.network_saved

    def observe_endurance(self, snapshot, origin_ns, link_up):
        with_deadline = min(self.deadline, time.monotonic() + self.idle)
        cpp, java = self.peers["cpp"], self.peers["java"]
        cpp.send("progress")
        confirmed, dropped = map(int, cpp.receive(with_deadline).split())
        cpp.send("queue")
        queue = int(cpp.receive(with_deadline))
        java.send("gc")
        gc_count, gc_ms = map(int, java.receive(with_deadline).split())
        participants = {role: snapshot["groups"][str(peer.pid)] for role, peer in self.peers.items()}
        if self.broker is not None:
            participants["broker"] = snapshot["groups"][str(self.broker.pid)]
        elapsed = time.monotonic_ns() - origin_ns
        if confirmed != self.last_confirmation[0]:
            self.last_confirmation = confirmed, elapsed
        timing = self.plan["manifest"]["request"]["timing"]
        warmup_ns = timing["warmup_s"] * 10**9
        if warmup_ns <= elapsed < warmup_ns + timing["measure_s"] * 10**9:
            link_up = link_up and elapsed - max(warmup_ns, self.last_confirmation[1]) <= 10 * 10**9
        self.resource_journal.append(dict(elapsed_ns=elapsed, confirmed=confirmed, dropped=dropped,
                                          link_up=link_up, queue=queue, disk_bytes=snapshot["disk"], gc_count=gc_count,
                                          gc_ns=gc_ms * 10**6, collector_cpu_ns=time.process_time_ns(), participants=participants))

    def network_origin(self, barrier_start):
        peer = self.peers["cpp"]
        limit = self.plan["manifest"]["plan"]["settings"]["quotas"]["startup_s"] if self.long_run else self.idle
        until = min(self.deadline, time.monotonic() + limit)
        while time.monotonic() < until:
            peer.send("origin")
            origin = int(peer.receive(min(until, time.monotonic() + self.idle)))
            if barrier_start <= origin <= time.monotonic_ns():
                return origin
            time.sleep(0.05)
        raise Failure("network_barrier")

    def _run(self, cancelled):
        self.prepare(cancelled)
        barrier_start = time.monotonic_ns()
        self.start()
        timing = self.plan["manifest"]["request"]["timing"]
        idle = self.scenario == "S01"
        origin_ns = time.monotonic_ns()
        if self.network is not None or self.long_run:
            origin_ns = self.network_origin(barrier_start)
        self.network_origin_ns = origin_ns
        origin = origin_ns / 10**9
        next_sample = 0
        sample_seconds = duration_profiles()[self.duration_profile]["sample_ms"] / 1000 if self.resource_journal else 0.2
        while True:
            if cancelled():
                raise Failure("cancelled")
            if self.broker is not None and self.broker.process.poll() is not None:
                raise Failure("broker_exit")
            if self.scenario == "S07":
                interrupt_participant(self, origin_ns, timing["warmup_s"])
            if self.network is not None:
                peer = self.peers["cpp"]
                peer.send("progress")
                acknowledged = int(peer.receive(min(self.deadline, time.monotonic() + self.idle)).split()[0])
                self.network.tick(origin_ns, acknowledged)
            states = self.status()
            for role, state in states.items():
                if state.startswith("failed"):
                    raise Failure(role + "_" + state)
            complete = states["cpp"] == "complete"
            if complete and not self.long_run:
                break
            now = time.monotonic()
            if not self.nodes and (now >= next_sample or complete):
                next_sample = now + sample_seconds
                participants = list(self.peers.values())
                if self.broker is not None:
                    participants.append(self.broker)
                snapshot = resources(participants, self.path if self.long_run else self.work, measure_idle=idle,
                                     measure_descriptors=self.resource_journal is not None)
                if not self.long_run:
                    self.events[-1]["resources"] = snapshot
                if self.broker is not None:
                    self.broker.samples.append(snapshot["groups"][str(self.broker.pid)])
                if self.resource_journal is not None:
                    self.observe_endurance(snapshot, origin_ns, states["java"] == "running")
            elapsed = time.monotonic() - origin - timing["warmup_s"]
            if complete:
                self.duration_elapsed_ns = int(elapsed * 1e9)
                break
            if elapsed >= timing["measure_s"]:
                self.phase = "draining"
            elif elapsed >= 0:
                self.phase = "measuring"
            time.sleep(0.2)
        if not self.finish_network():
            raise Failure("cleanup_unproven")
        if self.resource_journal is not None:
            self.resource_journal.flush()
        self._both("drain", "drained")
        self.phase = "writing"
        self._both("report", "written")
        self._both("stop", "stopped")
        if self.plan["adapter"] == "T21":
            # The peers have acknowledged stop and are closing their Kafka clients.
            for peer in self.peers.values():
                peer.grace = 6
        if self.nodes and not all([peer.close() for peer in self.peers.values()]):
            raise Failure("node_cleanup")
        self._collect()
        self.stop("ok")
