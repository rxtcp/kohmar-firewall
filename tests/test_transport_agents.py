"""Network acceptance with the private benchmark certificates and agents only."""

import argparse
import asyncio
import base64
from contextlib import closing, suppress
import socket
import http.client
import json
import os
import shutil
import ssl
import subprocess
import stat
import struct
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from check_transport import REFERENCE, verify_attempt  # noqa: E402
from interaction.executor import store  # noqa: E402
from lab_credentials import issue_certificates  # noqa: E402
from interaction.peer import Failure  # noqa: E402
from interaction.t01 import PollAttempt, read, rows  # noqa: E402

RPC_ADAPTERS = ("T05", "T13")


def varint(value):
    return bytes([value]) if value < 128 else bytes([128 | (value & 127)]) + varint(value >> 7)


def protobuf_request(attempt, length=0, version=1, snapshot=1):
    """Independent minimal v1 wire fixture. The timestamp field carries the padding."""
    prefix = bytes([8, version, 18, 3]) + b"lab" + bytes([26, 36]) + attempt.encode() + bytes([32, snapshot, 42])
    suffix = bytes([48, 0, 56, 1, 74, 0])
    size = length - len(prefix) - len(suffix) - 3 if length else 0
    return prefix + varint(size) + b"x" * size + suffix


def alert_rpc(attempt, ordinal):
    def field(number, value):
        if isinstance(value, int):
            return varint(number << 3) + varint(value)
        if isinstance(value, str):
            value = value.encode()
        return varint(number << 3 | 2) + varint(len(value)) + value

    sample = REFERENCE["message"](42, 0, ordinal - 1, "alert", 256)
    a = sample["body"]
    rule = a["rule_id"]
    body = (field(1, int(a["alert_id"])) + field(2, 1 if a["detector"] == "pst" else 2) + field(3, a["score_milli"])
            + field(4, 2 * rule if rule >= 0 else -2 * rule - 1) + field(5, a["label"]) + field(6, a["pad"]))
    benchmark = (field(1, 1) + field(2, sample["source_id"]) + field(3, sample["stream_id"]) + field(4, ordinal)
                 + field(5, sample["correlation_id"]) + field(6, sample["payload_bytes"]) + field(7, sample["actual_bytes"])
                 + field(8, sample["content_sha256"]) + field(13, body))
    event = field(1, ordinal) + field(2, 0) + field(3, "") + field(4, "alert") + field(5, "measure") + field(6, benchmark)
    request = protobuf_request(attempt, snapshot=ordinal)[:-2] + field(9, field(1, event))
    receipt = field(1, sample["correlation_id"]) + field(2, sample["content_sha256"]) + field(3, 0)
    reply = field(1, 1) + field(2, attempt) + field(3, ordinal) + field(4, receipt)
    return request, reply


class AgentCase(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)

    def attempt(self, **options):
        params = dict(seconds=1, rate=3, warmup=1, drain=2, cooldown=0, placement=args.placement, adapter=args.adapter)
        profile = options.pop("profile", "controlled")
        return PollAttempt(self.directory, args.cpp, args.jar, profile, 100, **(params | options))

    def keep(self, attempt):
        self.assertFalse(attempt.quarantined())
        self.assertFalse((attempt.path / "work").exists())
        self.assertTrue(read(attempt.path, "result.json")["clean"])
        if args.evidence:
            shutil.copytree(attempt.path, args.evidence / attempt.attempt_id)


class Transport(AgentCase):
    def test_controls_have_unique_verified_variant_ids(self):
        if args.adapter in ("T03", "T04", "T14", *RPC_ADAPTERS):
            with self.assertRaises((ValueError, Failure)):
                self.attempt(controls={"connection": "two"})
            return
        variants = set()
        inputs = set()
        for change in ({}, {"security": "mtls12"}, {"connection": "two"}, {"compression": "deflate_request"}):
            with self.subTest(change=change):
                attempt = self.attempt(controls=change)
                result = attempt.execute()
                self.keep(attempt)
                self.assertEqual(result["status"], "complete", result)
                self.assertEqual(verify_attempt(attempt.path)["acknowledged"], "3")
                run = attempt.plan["manifest"]["runs"][0]
                variants.add(run["variant_id"])
                inputs.add(run["inputs_sha256"])
                ticks = rows(attempt.path / "polls.jsonl")
                self.assertEqual(len({t["client_port"] for t in ticks}), 2 if "connection" in change else 1)
                if "security" in change:
                    self.assertEqual({t["tls"] for t in ticks}, {"TLSv1.2"})
                if "compression" in change:
                    # Deflate adds a wrapper. An empty 100-byte Protobuf poll can grow by eight bytes.
                    handlers = rows(attempt.path / "handler.jsonl")
                    for tick, handler in zip(ticks, handlers, strict=True):
                        self.assertEqual(tick["uncompressed_bytes"], handler["uncompressed_bytes"])
                        self.assertEqual(tick["request_bytes"], handler["request_bytes"])
                        self.assertEqual(handler["compression"], "deflate_request")
                        if tick["events"]:
                            self.assertLess(int(tick["request_bytes"]), int(tick["uncompressed_bytes"]))
        self.assertEqual(len(variants), 4)
        self.assertEqual(len(inputs), 1)

    def test_observed_queue_and_resources(self):
        for direction in ("cpp_to_java", "java_to_cpp"):
            attempt = self.attempt(direction=direction)
            self.assertEqual(attempt.execute()["status"], "complete")
            self.keep(attempt)
            summary = read(attempt.path, "summary.json")
            self.assertTrue(1 <= summary["queue_peak"] <= 3)
            resources = read(attempt.path / "java", "index.json")["runtime"]
            self.assertGreaterEqual(int(resources["gc_ms"]), 0)
            self.assertGreater(int(resources["allocated_bytes"]), 0)

    def test_coordinator_loss_is_quarantined_until_proven_stopped(self):
        attempt = self.attempt()
        with attempt:
            attempt.prepare()
            attempt.start()
            peer = attempt.peers["cpp"]
            if args.placement == "two_hosts":
                peer.channel.shutdown(socket.SHUT_RDWR)
            else:
                peer.process.kill()
            attempt.stop("interrupted")
        record = read(attempt.path, "result.json")
        self.assertNotEqual(record["status"], "complete")
        self.assertFalse(attempt.accepts(record | {"generation": record["generation"] + 1}))
        if args.placement == "two_hosts":
            self.assertTrue(attempt.quarantined())
            with self.assertRaisesRegex(Failure, "quarantined"):
                attempt.execute()
            self.assertFalse((attempt.work / "tls").exists())
            self.assertTrue(attempt.reconcile())
            self.assertFalse(attempt.quarantined())
        self.keep(attempt)
        following = self.attempt(warmup=2, drain=5)
        resumed = following.execute()
        self.keep(following)
        self.assertEqual(resumed["status"], "complete", resumed)

    def check_deadline(self):
        attempt = self.attempt(fault="deadline", drain=6)
        attempt.execute()
        self.keep(attempt)
        calls = rows(attempt.path / "polls.jsonl")
        self.assertIn(4, [row.get("rpc_status") for row in calls])
        self.assertGreater(calls[-1]["session"], 1)
        self.assertEqual(read(attempt.path, "report.json")["acknowledged"], "3")

    def test_delivery(self):
        if args.adapter in RPC_ADAPTERS:
            self.check_deadline()
        for direction in ("cpp_to_java", "java_to_cpp"):
            rate = 2 if direction == "java_to_cpp" else 10
            attempt = self.attempt(rate=rate, seconds=100 // rate, direction=direction)
            result = attempt.execute()
            self.keep(attempt)
            self.assertEqual(result["status"], "complete", result)
            report = verify_attempt(attempt.path)
            self.assertEqual([report[k] for k in ("planned", "submitted", "delivered", "acknowledged")], ["100"] * 4)
            self.assertEqual(report["duplicates"], "0")
            if args.adapter in ("T03", "T04"):
                self.assertEqual(result["status"], "complete")
                polls = rows(attempt.path / "polls.jsonl")
                self.assertEqual(len(rows(attempt.path / "handler.jsonl")), len(polls))
                measured_and_cold = [poll for poll in polls if poll["phase"] != "warmup" or not poll["events"]]
                self.assertEqual(len(measured_and_cold), 101)
                self.reject_changed_frame(attempt.path)

    def reject_changed_frame(self, folder):
        with tempfile.TemporaryDirectory() as copy:
            altered = Path(copy) / "copy"
            shutil.copytree(folder, altered)
            path = altered / "handler.jsonl"
            lines = rows(path)
            lines[-1]["opcode"] = 3 - lines[-1]["opcode"]
            path.write_text("".join(json.dumps(line) + "\n" for line in lines))
            with self.assertRaisesRegex(ValueError, "websocket"):
                verify_attempt(altered)

    def test_one_effect_after_lost_reply(self):
        for fault in ("before", "after", "slow"):
            with self.subTest(fault=fault):
                attempt = self.attempt(fault=fault)
                result = attempt.execute()
                self.keep(attempt)
                summary = read(attempt.path, "summary.json")
                self.assertEqual(summary["report"]["acknowledged"], "3")
                self.assertEqual(summary["report"]["delivered"], "3")
                self.assertEqual(summary["max_in_flight"], 1)
                ticks = rows(attempt.path / "polls.jsonl")
                if fault == "slow":
                    self.assertTrue(any(int(t.get("response_ns", 0)) > 300000000 for t in ticks if t["events"]))
                    self.assertEqual(summary["report"]["duplicates"], "0")
                else:
                    failed, = [tick for tick in ticks if not tick["acknowledged"]]
                    batch = failed["events"]
                    self.assertGreater(batch, 0)
                    self.assertEqual(summary["report"]["duplicates"], str(batch if fault == "after" else 0))
                    self.assertEqual(summary.get("http_errors", summary.get("stream_errors")), 1)
                    self.assertEqual(summary["report"]["transmissions"], str(3 + batch))
                    self.assertEqual(sum(not t["reused"] for t in ticks), 2)
                self.assertEqual(result["reason"], "ok" if fault == "slow" else "mismatch")

    def test_data_stop_keeps_control(self):
        attempt = self.attempt()
        with attempt:
            attempt.prepare()
            attempt.start()
            time.sleep(1.3)
            attempt.drop_data()
            self.assertEqual(attempt.status()["java"], "disconnected")
            for peer in attempt.peers.values():
                self.assertEqual(peer.probe(2), "reject")
                self.assertEqual(peer.replay(), peer.last)
            attempt._both("stop", "stopped")
            attempt.stop("cancelled")
        self.keep(attempt)
        self.assertEqual(read(attempt.path, "result.json")["status"], "cancelled")
        following = self.attempt(warmup=2, drain=5)
        resumed = following.execute()
        self.keep(following)
        self.assertEqual(resumed["status"], "complete", resumed)

    def test_unauthorized_destination_and_identity(self):
        for fault in ("wrong_server", "untrusted_server", "other_client"):
            def issue(directory, clients, days, *, server_ip, case=fault):
                issue_certificates(directory, [*clients, "other"], days,
                                   server_ip="127.0.0.2" if case == "wrong_server" else server_ip)

            attempt = self.attempt()
            provision = attempt._provision

            def prepare(role, directory, case=fault, original=provision, work=attempt.work):
                original(role, directory)
                if role == "cpp" and case == "untrusted_server":
                    shutil.copy(work / "tls/other.pem", directory / "ca.pem")
                if role == "cpp" and case == "other_client":
                    for suffix in ("key", "pem"):
                        shutil.copy(work / "tls" / ("other." + suffix), directory / ("device." + suffix))

            with patch("interaction.t01.issue_certificates", issue), patch.object(attempt, "_provision", prepare):
                result = attempt.execute()
            self.keep(attempt)
            self.assertEqual(result["status"], "failed", fault)
            self.assertEqual(read(attempt.path, "report.json")["delivered"], "0")
            self.assertFalse(any(t["acknowledged"] for t in rows(attempt.path / "polls.jsonl")))
            self.assertEqual(rows(attempt.path / "handler.jsonl"), [])

    def test_cancel_during_slow_response(self):
        attempt = self.attempt(fault="slow")
        with attempt:
            attempt.prepare()
            attempt.start()
            time.sleep(1.15)
            self.assertEqual(attempt.status()["java"], "running")
            raise Failure("cancelled")
        self.keep(attempt)
        self.assertEqual(read(attempt.path, "result.json")["reason"], "cancelled")

    def grpc_boundaries(self, attempt):
        import grpc
        credentials = attempt.work / "tls"
        port = attempt.peers["java"].port

        def connect(client):
            creds = grpc.ssl_channel_credentials((credentials / "ca.pem").read_bytes(),
                                                 (credentials / "device.key").read_bytes() if client else None,
                                                 (credentials / "device.pem").read_bytes() if client else None)
            target = f"127.0.0.1:{port}"
            options = [("grpc.enable_retries", 0)]
            if args.adapter == "T13":
                target = f"unix:{attempt.work / 'ipc.sock'}"
                options.append(("grpc.ssl_target_name_override", "127.0.0.1"))
            return grpc.secure_channel(target, creds, options=options)

        empty = protobuf_request(attempt.attempt_id)
        route = "/kohmar.transport.v1.Exchange/Transfer"
        with connect(False) as channel, self.assertRaises(grpc.RpcError) as rejected:
            list(channel.stream_stream(route)(iter([empty]), timeout=4))
        self.assertIn(rejected.exception.code(), (grpc.StatusCode.UNAVAILABLE, grpc.StatusCode.UNAUTHENTICATED))
        with connect(True) as channel:
            call = channel.stream_stream(route)
            for data, code in ((protobuf_request(attempt.attempt_id, 1048577), grpc.StatusCode.RESOURCE_EXHAUSTED),
                               (protobuf_request(attempt.attempt_id, version=2), grpc.StatusCode.ABORTED),
                               (empty[:-1], grpc.StatusCode.INTERNAL)):
                with self.assertRaises(grpc.RpcError) as rejected:
                    list(call(iter([data]), timeout=4))
                self.assertEqual(rejected.exception.code(), code)
            # Half-close immediately and continue reading until both application replies arrive.
            responses = call(iter([protobuf_request(attempt.attempt_id, 1048576), empty]), timeout=6)
            payloads = list(responses)
            self.assertEqual(len(payloads), 2)
            self.assertTrue(all(attempt.attempt_id.encode() in p for p in payloads))
            self.assertEqual(responses.code(), grpc.StatusCode.OK)
        agent = attempt.peers["java"]
        agent.send("drop")
        self.assertEqual(agent.receive(time.monotonic() + 5), "disconnected")
        attempt._both("stop", "stopped")
        attempt.stop("cancelled")
        self.assertEqual(read(attempt.work / "java", "index.json")["missing"], "0")
        frames = rows(attempt.work / "java/handler.jsonl")
        self.assertEqual([x["request_bytes"] for x in frames], ["1048576", str(len(empty))])
        self.assertEqual(frames[0]["session"], frames[1]["session"])

    def websocket_boundaries(self, attempt):
        credentials = attempt.work / "tls"
        port = attempt.peers["java"].port
        binary = args.adapter == "T04"
        opcode = 2 if binary else 1

        def connect(authenticated=True):
            tls = ssl.create_default_context(cafile=str(credentials / "ca.pem"))
            if authenticated:
                tls.load_cert_chain(credentials / "device.pem", credentials / "device.key")
            sock = tls.wrap_socket(socket.socket(), server_hostname="127.0.0.1")
            self.addCleanup(sock.close)
            sock.settimeout(4)
            sock.connect(("127.0.0.1", port))
            key = base64.b64encode(os.urandom(16))
            sock.sendall(b"GET /benchmark/v1/stream HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\n"
                         b"Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " + key + b"\r\n\r\n")
            header = b""
            while not header.endswith(b"\r\n\r\n"):
                part = sock.recv(1)
                if not part:
                    raise EOFError()
                header += part
            self.assertTrue(header.startswith(b"HTTP/1.1 101 "))
            return sock

        def frame(body, kind=opcode, final=True):
            n = len(body)
            length = bytes([128 + n]) if n < 126 else (bytes([254]) + n.to_bytes(2) if n < 65536
                                                       else bytes([255]) + n.to_bytes(8))
            mask = os.urandom(4)
            return bytes([kind | (128 if final else 0)]) + length + mask + bytes(
                x ^ mask[i % 4] for i, x in enumerate(body))

        def get(sock, kind=opcode):
            def exact(size):
                data = bytearray()
                while len(data) < size:
                    chunk = sock.recv(size - len(data))
                    if not chunk:
                        raise EOFError()
                    data.extend(chunk)
                return bytes(data)
            code, length = exact(2)
            self.assertEqual(code, 128 | kind)
            if length in (126, 127):
                length = int.from_bytes(exact(2 if length == 126 else 8))
            self.assertLessEqual(length, 1048576)
            return exact(length)

        with self.assertRaises((ssl.SSLError, ConnectionResetError, EOFError)):
            connect(False)
        header = dict(version=1, boot_id=attempt.attempt_id, device_id="lab", snapshot_sequence="1",
                      captured_at="Москва", events=[], results=[])
        empty = protobuf_request(attempt.attempt_id) if binary else json.dumps(header, ensure_ascii=False).encode()
        limit = protobuf_request(attempt.attempt_id, 1048576) if binary else empty.ljust(1048576)
        bad = protobuf_request(attempt.attempt_id, version=2) if binary else json.dumps(header | {"version": 2}).encode()
        for value in (frame(empty, 3 - opcode), frame(empty[:-1]), frame(bad),
                      frame(limit, final=False) + frame(b"x", 0)):
            with connect() as sock:
                with self.assertRaises((ConnectionResetError, EOFError, BrokenPipeError)):
                    sock.sendall(value)
                    get(sock)
        # A previous complete message remains acknowledged. A corrupt neighbour closes
        # only this session. The next valid request must work on a fresh connection.
        if binary:
            with connect() as sock:
                sock.sendall(frame(empty))
                self.assertTrue(get(sock))
                sock.sendall(frame(empty[:-1] + bytes([127])))
                with self.assertRaises((ConnectionResetError, EOFError)):
                    get(sock)
        cut = len(empty) // 2 if binary else empty.index("М".encode()) + 1
        with connect() as sock:
            sock.sendall(frame(empty[:cut], final=False) + frame(b"x", 9))
            self.assertEqual(get(sock, 10), b"x")
        with connect() as sock:
            sock.sendall(frame(empty[:cut], final=False) + frame(b"y", 9) + frame(empty[cut:], 0))
            self.assertEqual(get(sock, 10), b"y")
            self.assertTrue(get(sock))
            sock.sendall(frame(limit) + frame(empty))
            self.assertTrue(get(sock))
            self.assertTrue(get(sock))
            sock.sendall(frame(b"\x03\xe8", 8))
            self.assertEqual(get(sock, 8), b"\x03\xe8")
        agent = attempt.peers["java"]
        agent.send("drop")
        self.assertEqual(agent.receive(time.monotonic() + 4), "disconnected")
        attempt._both("stop", "stopped")
        attempt.stop("cancelled")
        frames = rows(attempt.work / "java/handler.jsonl")
        self.assertEqual(len(frames), 4 if binary else 3)
        if binary:
            self.assertLess(frames[0]["session"], frames[1]["session"])
            frames = frames[1:]
        self.assertEqual([f["fragments"] for f in frames], [2, 1, 1])
        self.assertEqual(frames[0]["controls"], 1)
        self.assertEqual(frames[1]["request_bytes"], "1048576")

    def test_stream_overload_and_return_path(self):
        if args.adapter in ("T01", "T02"):
            return self.check_command_capacity()
        attempt = self.attempt(command=True, rate=1000, fault="slow_reader", drain=4)
        result = attempt.execute()
        self.keep(attempt)
        summary = read(attempt.path, "summary.json")
        self.assertEqual(result["status"], "complete")
        self.assertTrue(summary["stream_closed"])
        self.assertEqual(summary["commands"], 1)
        if args.adapter in RPC_ADAPTERS:
            report = verify_attempt(attempt.path)
            if any("late_ack_ns" in row for row in rows(attempt.path / "polls.jsonl")):
                self.assertGreater(int(report["unconfirmed"]), 0)
        self.assertEqual(summary["queue_peak"], 512)
        self.assertTrue(any(row.get("read_pause_ms") == 750 for row in rows(attempt.path / "handler.jsonl")))
        self.assertGreater(int(summary["dropped"]), 0)
        self.assertEqual(summary["report"]["unsent"], summary["dropped"])

    def check_command_capacity(self):
        with self.assertRaises(Failure):
            self.attempt(direction="java_to_cpp", rate=100, seconds=10)

    def test_boundaries_and_client_authentication(self):
        attempt = self.attempt(rate=64, placement="same_host")
        with attempt:
            attempt.prepare()
            if args.adapter in RPC_ADAPTERS:
                return self.grpc_boundaries(attempt)
            if args.adapter in ("T03", "T04"):
                return self.websocket_boundaries(attempt)
            credentials = attempt.work / "tls"
            port = attempt.peers["java"].port

            binary = args.adapter == "T02"
            media_type = "application/x-protobuf" if binary else "application/json"
            route = {"T02": "/benchmark/v1/protobuf", "T14": "/benchmark/v1/long-poll",
                     "T15": "/benchmark/v1/sse/results"}.get(args.adapter, "/device/v1/exchange")

            def post(body, client=True, trusted=True, media=media_type):
                context = ssl.create_default_context(cafile=str(credentials / "ca.pem") if trusted else None)
                if client:
                    context.load_cert_chain(credentials / "device.pem", credentials / "device.key")
                connection = http.client.HTTPSConnection("127.0.0.1", port, context=context, timeout=5)
                try:
                    connection.request("POST", route, body, {"Content-Type": media})
                    response = connection.getresponse()
                    response.read()
                    return response.status
                finally:
                    connection.close()

            base = dict(version=1, boot_id=attempt.attempt_id, device_id="lab", snapshot_sequence="1", events=[], results=[])
            empty = protobuf_request(attempt.attempt_id) if binary else json.dumps(base).encode()
            for options in (dict(client=False), dict(trusted=False)):
                with self.assertRaises((ssl.SSLError, http.client.RemoteDisconnected, ConnectionResetError)):
                    post(empty, **options)
            self.assertEqual(post(empty, media="text/plain"), 415)
            if binary:
                self.assertEqual(post(protobuf_request(attempt.attempt_id, 1048577)), 413)
                self.assertEqual(post(protobuf_request(attempt.attempt_id, 1048576)), 200)
                self.assertEqual(post(empty[:-1]), 400)
                self.assertEqual(post(empty[:-1] + bytes([127])), 400)
                self.assertEqual(post(protobuf_request(attempt.attempt_id, version=2)), 400)
                self.assertEqual(post(empty), 200)
            else:
                self.json_boundaries(post, base, empty)
            attempt._both("stop", "stopped")
            attempt.stop("cancelled")
        self.keep(attempt)
        self.assertEqual(read(attempt.path, "result.json")["reason"], "cancelled")

    def json_boundaries(self, post, base, empty):
        self.assertEqual(post(empty.ljust(1048577)), 413)
        self.assertEqual(post(empty.ljust(1048576)), 200)
        self.assertEqual(post(empty[:-1]), 400)
        self.assertEqual(post(json.dumps(base | {"version": 2})), 400)
        events = [dict(benchmark=REFERENCE["message"](42, 0, i, "alert", 256), phase="measure",
                       sequence=str(i+1), send_index=0, type="alert") for i in range(64)]
        self.assertEqual(post(json.dumps(base | {"events": events + [events[0]]})), 400)
        self.assertEqual(post(json.dumps(base | {"events": events})), 200)
        events[0]["benchmark"]["body"]["label"] = "changed"
        self.assertEqual(post(json.dumps(base | {"events": events})), 409)
        self.assertEqual(post(empty), 200)


def owned_sockets(pid):
    process = Path("/proc", str(pid))
    inodes = set()
    for descriptor in (process / "fd").iterdir():
        with suppress(FileNotFoundError):
            target = os.readlink(descriptor)
            if target.startswith("socket:["):
                inodes.add(target[8:-1])
    net = process / "net"
    unix = [row for line in (net / "unix").read_text().splitlines()[1:] if (row := line.split(maxsplit=7))[6] in inodes]
    tcp = {}
    for table in ("tcp", "tcp6"):
        tcp[table] = [row for line in (net / table).read_text().splitlines()[1:] if (row := line.split())[9] in inodes]
    return {"pid": pid, "unix": unix, **tcp}


class GrpcUnix(Transport):
    def test_existing_socket_path_is_preserved(self):
        attempt = self.attempt()
        with attempt:
            path = attempt.work / "ipc.sock"
            path.write_bytes(b"occupied")
            with self.assertRaisesRegex(Failure, "^socket_occupied$"):
                attempt.prepare()
            attempt.stop("socket_occupied")
        self.assertEqual(path.read_bytes(), b"occupied")
        self.assertTrue(attempt.quarantined())
        self.assertFalse(attempt.reconcile())
        path.unlink()
        self.assertTrue(attempt.reconcile())
        self.keep(attempt)

    def test_kernel_path_and_socket_unavailable(self):
        working = self.attempt(warmup=2, seconds=2, drain=3)
        observations = {}

        def observe(attempt, *, socket_expected):
            if not attempt.peers or attempt.phase != "warming_up" or attempt.attempt_id in observations:
                return False
            sample = {name: owned_sockets(agent.pid) for name, agent in attempt.peers.items()}
            self.assertTrue(all(not (row['tcp'] or row['tcp6']) for row in sample.values()), sample)
            self.assertEqual(attempt.peers["java"].port, 0)
            if socket_expected and not any(row[5] == "03" for row in sample["cpp"]["unix"]):
                return False
            if socket_expected:
                self.assertTrue(any(row[3] == "00010000" and row[-1] == "../ipc.sock" for row in sample["java"]["unix"]), sample)
            observations[attempt.attempt_id] = sample
            return False

        self.assertEqual(working.execute(lambda: observe(working, socket_expected=True))["status"], "complete")
        self.assertIn(working.attempt_id, observations)
        store(working.path, "socket-observation.json", observations[working.attempt_id])
        self.assertEqual(verify_attempt(working.path)["acknowledged"], "6")
        self.keep(working)

        missing = self.attempt(warmup=2, drain=3)
        start = missing.start

        def unlink_owned_channel():
            channel = missing.work / "ipc.sock"
            state = channel.lstat()
            self.assertTrue(stat.S_ISSOCK(state.st_mode))
            self.assertEqual(stat.S_IMODE(state.st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(missing.work.stat().st_mode), 0o700)
            self.assertEqual((missing.work / "java/uds-owner").read_text(), f"{state.st_dev} {state.st_ino}")
            channel.unlink()
            start()

        with patch.object(missing, "start", unlink_owned_channel):
            outcome = missing.execute(lambda: observe(missing, socket_expected=False))
        self.assertEqual((outcome["status"], outcome["clean"]), ("failed", True), outcome)
        self.assertEqual(read(missing.path, "report.json")["acknowledged"], "0")
        calls = rows(missing.path / "polls.jsonl")
        self.assertTrue(calls and all(row.get("rpc_status") == 14 and not row["acknowledged"] for row in calls), calls)
        store(missing.path, "socket-observation.json", observations[missing.attempt_id])
        self.keep(missing)

        following = self.attempt(warmup=2)
        self.assertEqual(following.execute()["status"], "complete")
        self.assertEqual(verify_attempt(following.path)["acknowledged"], "3")
        self.keep(following)


class HttpsLongPoll(Transport):
    def test_disconnect_pending_long_poll_keeps_control(self):
        attempt = self.attempt(direction="java_to_cpp", rate=1, warmup=5)
        with attempt:
            attempt.prepare()
            attempt.start()
            time.sleep(0.25)
            before = time.monotonic()
            attempt.drop_data()
            elapsed = time.monotonic() - before
            states = attempt.status()
            store(attempt.path, "long-poll-disconnect.json", {"control": states, "elapsed_s": elapsed})
            self.assertEqual(states["java"], "disconnected")
            self.assertLess(elapsed, 2.0)
            attempt._both("stop", "stopped")
            attempt.stop("cancelled")
        self.keep(attempt)

    def test_idle_wait_disconnect_ready_command_and_idempotent_result(self):
        attempt = self.attempt(direction="java_to_cpp", rate=1, warmup=6, drain=3)
        with attempt:
            attempt.prepare()
            java = attempt.peers["java"]
            java.send("start")
            self.assertEqual(java.receive(time.monotonic() + 3), "running")
            start = time.monotonic()
            credentials = attempt.work / "tls"
            context = ssl.create_default_context(cafile=str(credentials / "ca.pem"))
            context.load_cert_chain(credentials / "device.pem", credentials / "device.key")

            def open_poll(index, results=()):
                session = http.client.HTTPSConnection("127.0.0.1", java.port, context=context, timeout=4)
                self.addCleanup(session.close)
                body = dict(version=1, device_id="lab", boot_id=attempt.attempt_id, snapshot_sequence=str(index),
                            events=[], results=results)
                session.request("POST", "/benchmark/v1/long-poll", json.dumps(body).encode(), {"Content-Type": "application/json"})
                return session

            def response(session):
                reply = session.getresponse()
                self.assertEqual(reply.status, 200)
                return (reply.getheader("X-Benchmark-Poll-Outcome"), int(reply.getheader("X-Benchmark-Poll-Wait-Ns")),
                        json.loads(reply.read()))

            timeout, waited, empty = response(open_poll(1))
            self.assertEqual((timeout, empty["commands"]), ("timeout", []))
            self.assertGreaterEqual(waited, 750_000_000)
            abandoned = open_poll(2)
            time.sleep(0.1)
            self.assertLess(time.monotonic() - start, 4)
            abandoned.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            abandoned.close()

            time.sleep(max(0, start + 6.2 - time.monotonic()))
            first = response(open_poll(3))
            second = response(open_poll(4))
            self.assertEqual(first[:2], ("command", 0))
            self.assertEqual(second[:2], ("command", 0))
            command, = first[2]["commands"]
            resent, = second[2]["commands"]
            self.assertEqual(command["command_id"], resent["command_id"])
            self.assertEqual(resent["send_index"], command["send_index"] + 1)
            result = dict(command_id=resent["command_id"], correlation_id=resent["command_id"], status="applied",
                          content_sha256=resent["benchmark"]["content_sha256"], send_index=resent["send_index"])
            for index in (5, 6):
                outcome, duration, body = response(open_poll(index, [result]))
                self.assertEqual((outcome, duration, body["result_ack"]), ("immediate", 0, [result]))
            attempt._both("stop", "stopped")
            attempt.stop("cancelled")
            handler = rows(attempt.work / "java/handler.jsonl")
            failed, = [row for row in handler if row["snapshot"] == "2"]
            self.assertTrue(failed["reply_write_failed"], failed)
            index = read(attempt.work / "java", "index.json")
            journal = [row for block in index["blocks"] for row in rows(attempt.work / "java" / block["name"])]
            self.assertEqual(sum(row["ack_level"] == "handler" for row in journal), 1)
            store(attempt.path, "long-poll-reconnect.json", {"wait_ns": waited, "handler": handler, "observations": journal})
        self.keep(attempt)

    def test_stream_overload_and_return_path(self):
        attempt = self.attempt(rate=1000, drain=8, fault="slow")
        self.assertEqual(attempt.execute()["status"], "complete")
        summary = read(attempt.path, "summary.json")
        report = verify_attempt(attempt.path)
        self.assertEqual(summary["queue_peak"], 512)
        self.assertGreater(int(report["unsent"]), 0)
        self.assertEqual(report["submitted"], report["acknowledged"])
        self.keep(attempt)

    def test_lost_command_result_does_not_repeat_the_effect(self):
        attempt = self.attempt(direction="java_to_cpp", rate=1, warmup=2, scenario="S04", scenario_fault="command_retry")
        self.assertEqual(attempt.execute()["status"], "complete")
        report = verify_attempt(attempt.path)
        self.assertEqual((report["acknowledged"], report["duplicates"]), ("1", "1"))
        self.assertEqual(read(attempt.path, "summary.json")["commands"], 1)
        self.keep(attempt)

    def test_command_timeout_leaves_no_exchange_at_the_run_deadline(self):
        attempt = self.attempt(direction="java_to_cpp", rate=1, warmup=2, scenario="S04", scenario_fault="command_timeout")
        self.assertEqual(attempt.execute()["status"], "complete")
        report = verify_attempt(attempt.path)
        self.assertEqual((report["planned"], report["acknowledged"], report["errors"]), ("1", "0", "1"))
        polls = rows(attempt.path / "polls.jsonl")
        self.assertTrue(all(row["acknowledged"] for row in polls))
        self.assertTrue(any(0 < row["poll_budget_ms"] < 750 for row in polls))
        self.keep(attempt)


class SseRest(AgentCase):
    def test_sse_resume_rejects_gaps_and_keeps_one_unconfirmed_event(self):
        attempt = self.attempt(direction="java_to_cpp", rate=8, warmup=2, drain=3)
        with attempt:
            attempt.prepare()
            java = attempt.peers["java"]
            java.send("start")
            self.assertEqual(java.receive(time.monotonic() + 3), "running")
            credentials = attempt.work / "tls"
            context = ssl.create_default_context(cafile=str(credentials / "ca.pem"))
            context.load_cert_chain(credentials / "device.pem", credentials / "device.key")

            def connection():
                session = http.client.HTTPSConnection("127.0.0.1", java.port, context=context, timeout=4)
                self.addCleanup(session.close)
                return session

            def subscribe(position):
                session = connection()
                session.request("GET", "/benchmark/v1/sse/events",
                                headers={"Accept": "text/event-stream", "Last-Event-ID": str(position)})
                return session, session.getresponse()

            for trusted, authenticated in ((False, True), (True, False)):
                unauthorized = ssl.create_default_context(cafile=str(credentials / "ca.pem") if trusted else None)
                if authenticated:
                    unauthorized.load_cert_chain(credentials / "device.pem", credentials / "device.key")
                with closing(http.client.HTTPSConnection("127.0.0.1", java.port, context=unauthorized, timeout=4)) as session:
                    with self.assertRaises((ssl.SSLError, http.client.RemoteDisconnected, ConnectionResetError)):
                        session.request("GET", "/benchmark/v1/sse/events", headers={"Accept": "text/event-stream"})
                        session.getresponse()

            def event(reply):
                while (line := reply.readline()) == b": ping\n":
                    self.assertEqual(reply.readline(), b"\n")
                self.assertTrue(line.startswith(b"id: "), line)
                self.assertEqual(reply.readline(), b"event: command\n")
                data = reply.readline()
                self.assertTrue(data.startswith(b"data: "), data)
                self.assertEqual(reply.readline(), b"\n")
                command, = json.loads(data[6:])["commands"]
                return int(line[4:]), command

            skipped, rejected = subscribe(6)
            self.assertEqual((rejected.status, rejected.getheader("X-Benchmark-SSE-Error")), (409, "position"))
            skipped.close()
            first, pending = subscribe(0)
            self.assertEqual((pending.status, pending.getheader("content-type")), (200, "text/event-stream"))
            # Delay consumption through several production ticks while upstream commands accumulate.
            time.sleep(2.6)
            first_id, command = event(pending)
            self.assertEqual((first_id, command["command_id"], command["send_index"]), (1, "1-1", 0))
            self.assertEqual((pending.readline(), pending.readline()), (b": ping\n", b"\n"))
            competing, busy = subscribe(first_id)
            self.assertEqual((busy.status, busy.getheader("X-Benchmark-SSE-Error")), (409, "subscriber"))
            competing.close()
            first.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            first.close()
            limit = time.monotonic() + 3
            while True:
                resumed, replay = subscribe(first_id)
                if replay.status == 200:
                    break
                self.assertEqual(replay.status, 409)
                resumed.close()
                self.assertLess(time.monotonic(), limit)
                time.sleep(0.1)
            repeat_id, repeated = event(replay)
            self.assertEqual((repeat_id, repeated["command_id"], repeated["send_index"]), (1, "1-1", 1))
            self.assertEqual(repeated["benchmark"], command["benchmark"])
            result = dict(command_id=repeated["command_id"], correlation_id=repeated["command_id"], status="applied",
                          content_sha256=repeated["benchmark"]["content_sha256"], send_index=repeated["send_index"])
            rest = connection()
            for index in (1, 2):
                body = dict(version=1, device_id="lab", boot_id=attempt.attempt_id, snapshot_sequence=str(index),
                            events=[], results=[result])
                rest.request("POST", "/benchmark/v1/sse/results", json.dumps(body).encode(), {"Content-Type": "application/json"})
                answer = rest.getresponse()
                self.assertEqual(answer.status, 200)
                response = json.loads(answer.read())
                self.assertEqual((response["commands"], response["result_ack"]), ([], [result]))
            rest.close()
            next_id, next_command = event(replay)
            self.assertEqual((next_id, next_command["command_id"]), (2, "1-2"))
            resumed.close()
            stale, too_old = subscribe(0)
            self.assertEqual((too_old.status, too_old.getheader("X-Benchmark-SSE-Error")), (409, "position"))
            stale.close()
            java.send("drop")
            self.assertEqual(java.receive(time.monotonic() + 4), "disconnected")
            attempt._both("stop", "stopped")
            attempt.stop("cancelled")
            handler = rows(attempt.work / "java/handler.jsonl")
            journal = [row for block in read(attempt.work / "java", "index.json")["blocks"]
                       for row in rows(attempt.work / "java" / block["name"])]
            self.assertEqual(sum(row["ack_level"] == "handler" for row in journal), 1)
            self.assertGreater(read(attempt.work / "java", "commands.json")["queue_peak"], 1)
            store(attempt.path, "sse-recovery.json", {"initial_position": first_id, "resumed_position": repeat_id,
                  "next_position": next_id, "gap_status": rejected.status, "old_status": too_old.status,
                  "concurrent_status": busy.status, "handler": handler, "observations": journal})
        self.keep(attempt)
        self.assertEqual(read(attempt.path, "result.json")["reason"], "cancelled")
        self.assertTrue((attempt.path / "sse-recovery.json").is_file())

    def test_receipt_replay_does_not_repeat_the_cpp_effect(self):
        attempt = self.attempt(direction="java_to_cpp", rate=1, warmup=2, scenario="S04", scenario_fault="command_retry")
        self.assertEqual(attempt.execute()["status"], "complete")
        report = verify_attempt(attempt.path)
        self.assertEqual((report["acknowledged"], report["duplicates"]), ("1", "1"))
        summary = read(attempt.path, "summary.json")
        self.assertEqual((summary["commands"], summary["sse"]["observed"], summary["sse"]["results"]), (1, 2, 1))
        self.keep(attempt)

    def test_sustained_application_round_trip_in_both_directions(self):
        for direction in ("cpp_to_java", "java_to_cpp"):
            with self.subTest(direction=direction):
                attempt = self.attempt(direction=direction, rate=50, seconds=2, warmup=2, drain=5)
                self.assertEqual(attempt.execute()["status"], "complete")
                report = verify_attempt(attempt.path)
                self.assertEqual((report["planned"], report["acknowledged"], report["duplicates"]), ("100", "100", "0"))
                summary = read(attempt.path, "summary.json")
                self.assertEqual(summary["sse"]["results"], 100 if direction == "java_to_cpp" else 0)
                self.keep(attempt)

    def test_slow_rest_consumer_limits_queue_and_preserves_receipts(self):
        attempt = self.attempt(rate=1000, drain=8, fault="slow")
        self.assertEqual(attempt.execute()["status"], "complete")
        summary = read(attempt.path, "summary.json")
        report = verify_attempt(attempt.path)
        self.assertEqual(summary["queue_peak"], 512)
        self.assertGreater(int(report["unsent"]), 0)
        self.assertEqual((report["submitted"], report["duplicates"]), (report["acknowledged"], "0"))
        self.keep(attempt)

    def test_awaiting_notification_can_be_cancelled(self):
        attempt = self.attempt(direction="java_to_cpp", warmup=6)
        with attempt:
            attempt.prepare()
            attempt.start()
            time.sleep(0.5)
            before = time.monotonic()
            attempt.drop_data()
            elapsed = time.monotonic() - before
            self.assertLess(elapsed, 2)
            self.assertEqual(attempt.status()["java"], "disconnected")
            store(attempt.path, "cancel-notification.json", {"elapsed_s": elapsed, "control": attempt.status()})
            attempt._both("stop", "stopped")
            attempt.stop("cancelled")
        self.keep(attempt)


class TlsTcp(AgentCase):
    def test_fragmented_coalesced_bounded_and_interrupted_frames(self):
        attempt = self.attempt(warmup=2)
        with attempt:
            attempt.prepare()
            java = attempt.peers["java"]
            java.send("start")
            self.assertEqual(java.receive(time.monotonic() + 3), "running")
            credentials = attempt.work / "tls"
            context = ssl.create_default_context(cafile=str(credentials / "ca.pem"))
            context.load_cert_chain(credentials / "device.pem", credentials / "device.key")
            address = ("127.0.0.1", java.port)

            def connect():
                raw = socket.create_connection(address, timeout=8)
                try:
                    return context.wrap_socket(raw, server_hostname=address[0])
                except BaseException:
                    raw.close()
                    raise

            def frame(payload):
                return struct.pack("!I", len(payload)) + payload

            def read_reply(channel):
                with channel.makefile("rb") as stream:
                    size = struct.unpack("!I", stream.read(4))[0]
                    self.assertLessEqual(size, 1 << 20)
                    response = stream.read(size)
                    self.assertEqual(len(response), size)
                    self.assertEqual(response[:2], b"\x08\x01")
                    return response

            document = protobuf_request(attempt.attempt_id)
            framed = frame(document)
            fragments = (framed[:1], framed[1:4], framed[4:5], framed[5:9], framed[9:])
            with connect() as channel:
                tls = channel.version()
                for part in fragments:
                    channel.sendall(part)
                    time.sleep(0.030)
                first = read_reply(channel)
            with connect() as channel:
                other = protobuf_request(attempt.attempt_id, snapshot=2)
                channel.sendall(frame(other) + frame(protobuf_request(attempt.attempt_id, length=1048576, snapshot=3)))
                with channel.makefile("rb") as responses:
                    for expected in (first, first):
                        size = struct.unpack("!I", responses.read(4))[0]
                        self.assertEqual(responses.read(size), expected)
            no_reply = []
            for name, request in (
                ("empty", struct.pack("!I", 0)),
                ("uint32", struct.pack("!I", 0xFFFFFFFF)),
                ("over_limit", struct.pack("!I", 1048577)),
                ("version", frame(protobuf_request(attempt.attempt_id, version=2))),
                ("damaged", frame(document[:-1] + b"\x7f")),
            ):
                with connect() as channel:
                    channel.sendall(request)
                    self.assertEqual(channel.recv(1), b"", name)
                    no_reply.append(name)
            for name, length in (("partial_prefix", 2), ("partial_payload", 8)):
                with connect() as channel:
                    channel.sendall(framed[:length])
                    with channel.unwrap():
                        pass
                    no_reply.append(name)
            with connect() as channel:
                started = time.monotonic()
                channel.sendall(framed[:8])
                self.assertEqual(channel.recv(1), b"")
                elapsed = time.monotonic() - started
                self.assertGreaterEqual(elapsed, 4.5)
                self.assertLess(elapsed, 8)
            with connect() as channel:
                channel.sendall(framed)
                self.assertEqual(read_reply(channel), first)
            java.send("drop")
            self.assertEqual(java.receive(time.monotonic() + 4), "disconnected")
            attempt._both("stop", "stopped")
            attempt.stop("cancelled")
            observed = rows(attempt.work / "java/handler.jsonl")
            self.assertEqual([row["snapshot"] for row in observed], ["1", "2", "3", "1"])
            errors = read(attempt.work / "java", "index.json")["tcp_errors"]
            self.assertEqual(errors, ["body_limit", "body_limit", "body_limit", "protocol_version",
                                      "protobuf_request", "truncated_header", "truncated_body", "timeout"])
            store(attempt.path, "tcp-boundaries.json", {"tls": tls, "fragment_sizes": list(map(len, fragments)),
                  "coalesced_sizes": [len(other), 1048576], "no_reply": no_reply, "timeout_s": elapsed,
                  "handler": observed, "errors": errors})
        self.keep(attempt)
        self.assertEqual(read(attempt.path, "result.json")["reason"], "cancelled")
        self.assertTrue((attempt.path / "tcp-boundaries.json").is_file())

    def test_one_hundred_handler_receipts_in_each_direction(self):
        for direction in ("cpp_to_java", "java_to_cpp"):
            with self.subTest(direction=direction):
                attempt = self.attempt(direction=direction, rate=50, seconds=2, warmup=2, drain=5)
                self.assertEqual(attempt.execute()["status"], "complete")
                report = verify_attempt(attempt.path)
                self.assertEqual((report["planned"], report["delivered"], report["acknowledged"], report["duplicates"]),
                                 ("100", "100", "100", "0"))
                self.keep(attempt)

    def test_java_partial_reply_is_one_cpp_ack(self):
        attempt = self.attempt(fault="split_reply", warmup=2)
        self.assertEqual(attempt.execute()["status"], "complete")
        report = verify_attempt(attempt.path)
        self.assertEqual((report["acknowledged"], report["duplicates"]), ("3", "0"))
        row, = [row for row in rows(attempt.path / "handler.jsonl") if row.get("split_reply")]
        tick, = [p for p in rows(attempt.path / "polls.jsonl") if p["snapshot"] == row["snapshot"]]
        self.assertGreater(int(tick["response_ns"]), 60_000_000)
        self.assertEqual(tick["response_sha256"], row["response_sha256"])
        self.keep(attempt)


class RabbitMq(AgentCase):
    def client(self, credentials, port, *, authenticate=True):
        import pika

        context = ssl.create_default_context(cafile=str(credentials / "ca.pem"))
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        if authenticate:
            context.load_cert_chain(credentials / "cpp.pem", credentials / "cpp.key")
        return pika.BlockingConnection(pika.ConnectionParameters(
            host="127.0.0.1", port=port, virtual_host="/kohmar",
            credentials=pika.PlainCredentials("bench", (credentials / "rabbit-password").read_text()),
            ssl_options=pika.SSLOptions(context, "127.0.0.1"), socket_timeout=4, stack_timeout=5,
            blocked_connection_timeout=5, connection_attempts=1))

    def test_handler_redelivery_uses_the_same_logical_id(self):
        attempt = self.attempt(warmup=2, fault="redeliver")
        outcome = attempt.execute()
        self.keep(attempt)
        self.assertEqual(outcome["status"], "complete", outcome)
        report = verify_attempt(attempt.path)
        self.assertEqual((report["acknowledged"], report["duplicates"]), ("3", "1"))
        redelivery, = [row for row in rows(attempt.path / "handler.jsonl") if row["request_redelivered"]]
        self.assertEqual(redelivery["consumer_epoch"], 2)
        self.assertEqual(redelivery["event_id"], "1-1")
        self.assertTrue(redelivery["request_consumer_ack"])

    def test_slow_consumer_bounds_the_producer_queue(self):
        attempt = self.attempt(warmup=2, rate=1000, drain=10, fault="slow_reader")
        outcome = attempt.execute()
        self.keep(attempt)
        self.assertEqual(outcome["status"], "complete", outcome)
        report = verify_attempt(attempt.path)
        self.assertEqual(read(attempt.path, "summary.json")["queue_peak"], 512)
        self.assertGreater(int(report["unsent"]), 0)
        self.assertEqual((report["acknowledged"], report["duplicates"]), (report["submitted"], "0"))
        delayed, = [entry for entry in rows(attempt.path / "handler.jsonl") if entry.get("read_pause_ms")]
        self.assertEqual(delayed["read_pause_ms"], 750)
        self.assertTrue(any(int(entry["response_ns"]) >= 650_000_000 for entry in rows(attempt.path / "polls.jsonl")))

    def test_broker_rejects_overflow_and_keeps_confirmed_messages(self):
        import pika

        attempt = self.attempt(warmup=2)
        capacity = 512
        with attempt:
            attempt.prepare()
            broker = attempt.broker
            queue = broker.topic + ".response"
            with self.client(attempt.work / "tls", broker.port) as client:
                channel = client.channel()
                channel.confirm_delivery()

                def publish(number):
                    channel.basic_publish(broker.topic, "response", b"message", mandatory=True,
                                          properties=pika.BasicProperties(delivery_mode=2, correlation_id=str(number)))

                for number in range(capacity):
                    publish(number)
                with self.assertRaises(pika.exceptions.NackError):
                    publish(capacity)
                self.assertEqual(channel.queue_declare(queue, passive=True).method.message_count, capacity)
                received = []
                for _ in range(capacity):
                    delivery, header, body = channel.basic_get(queue, auto_ack=False)
                    self.assertIsNotNone(delivery)
                    self.assertEqual(body, b"message")
                    received.append(int(header.correlation_id))
                    channel.basic_ack(delivery.delivery_tag)
                self.assertEqual(received, list(range(capacity)))
                self.assertEqual(channel.queue_declare(queue, passive=True).method.message_count, 0)
            store(attempt.path, "rabbit-overflow.json", {"confirmed": capacity, "rejected": 1, "received": received})
            attempt._both("stop", "stopped")
            attempt.stop("cancelled")
        self.keep(attempt)

    def test_version_size_and_broker_confirm_are_checked(self):
        import pika

        attempt = self.attempt(warmup=2, rate=8)
        with attempt:
            attempt.prepare()
            credentials = attempt.work / "tls"
            broker = attempt.broker
            with self.assertRaises((pika.exceptions.AMQPConnectionError, ssl.SSLError)):
                self.client(credentials, broker.port, authenticate=False)
            with self.client(credentials, broker.port) as client:
                channel = client.channel()
                channel.confirm_delivery()

                def publish(number, body, route="request"):
                    channel.basic_publish(broker.topic, route, body, mandatory=True,
                                          properties=pika.BasicProperties(content_type="application/x-protobuf",
                                                                          delivery_mode=2, correlation_id=str(number)))

                def consume():
                    end = time.monotonic() + 4
                    while time.monotonic() < end:
                        delivery, header, body = channel.basic_get(broker.topic + ".response", auto_ack=False)
                        if delivery is not None:
                            self.assertEqual((delivery.routing_key, header.delivery_mode), ("response", 2))
                            channel.basic_ack(delivery.delivery_tag)
                            return header.correlation_id, body
                        time.sleep(.025)
                    self.fail("no handler reply")

                with self.assertRaises(pika.exceptions.UnroutableError):
                    publish(1, protobuf_request(attempt.attempt_id), "not-bound")
                publish(1, protobuf_request(attempt.attempt_id, version=2))
                publish(2, protobuf_request(attempt.attempt_id, 1048576, snapshot=2))
                correlation, response = consume()
                self.assertEqual(correlation, "2")
                self.assertIn(attempt.attempt_id.encode(), response)
                for ordinal in range(3, 5):
                    request, expected = alert_rpc(attempt.attempt_id, ordinal)
                    publish(ordinal, request)
                    self.assertEqual(consume(), (str(ordinal), expected))
            java = attempt.peers["java"]
            java.send("drop")
            self.assertEqual(java.receive(time.monotonic() + 5), "disconnected")
            attempt._both("stop", "stopped")
            attempt.stop("cancelled")
            observed = rows(attempt.work / "java/handler.jsonl")
            self.assertEqual([row["snapshot"] for row in observed], ["2", "3", "4"])
            self.assertEqual(observed[0]["request_bytes"], "1048576")
            store(attempt.path, "rabbit-boundaries.json", {"rows": observed, "unroutable_rejected": True, "cert_required": True})
        self.keep(attempt)
        self.assertTrue((attempt.path / "rabbit-boundaries.json").is_file(), read(attempt.path, "result.json"))

    def test_durable_queue_survives_node_and_consumer_exit(self):
        import hashlib
        import pika
        from interaction.rabbit import RabbitBroker

        directory = self.directory / "rabbit"
        directory.mkdir(mode=0o700)
        (directory / "server.ssl.key-store-password").write_text("only-a-disposable-fixture")
        issue_certificates(directory, ["cpp"], days=1, server_localhost=True)
        broker = RabbitBroker(args.cpp.with_name("rabbit-runtime"), directory, "durable")
        payloads = [b"first persistent result", b"second persistent result"]
        try:
            broker.start()
            with self.client(directory, broker.port) as publisher:
                channel = publisher.channel()
                channel.queue_declare("durable", durable=True, arguments={"x-queue-type": "classic"})
                channel.confirm_delivery()
                for sequence, body in enumerate(payloads, 1):
                    channel.basic_publish("", "durable", body, mandatory=True,
                                          properties=pika.BasicProperties(delivery_mode=2, correlation_id=str(sequence)))
            first_pid = broker.pid
            self.assertTrue(broker.stop())
            broker.start()
            self.assertNotEqual(first_pid, broker.pid)
            program = """
import hashlib, pika, ssl, sys
from pathlib import Path
root = Path(sys.argv[1])
ctx = ssl.create_default_context(cafile=str(root/'ca.pem'))
ctx.load_cert_chain(root/'cpp.pem',root/'cpp.key')
credentials = pika.PlainCredentials('bench',(root/'rabbit-password').read_text())
params = pika.ConnectionParameters('127.0.0.1',int(sys.argv[2]),'/kohmar',credentials,
                                   ssl_options=pika.SSLOptions(ctx,'127.0.0.1'),connection_attempts=1)
conn = pika.BlockingConnection(params)
delivery, props, body = conn.channel().basic_get('durable', auto_ack=False)
print(props.correlation_id, hashlib.sha256(body).hexdigest(), delivery.redelivered, flush=True)
sys.stdin.read(1)
"""
            child = subprocess.Popen([sys.executable, "-B", "-c", program, str(directory), str(broker.port)],
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            with child:
                import select
                self.assertTrue(select.select([child.stdout], [], [], 5)[0])
                first = child.stdout.readline().strip()
                child.kill()
                self.assertLess(child.wait(timeout=3), 0)
            first_digest = hashlib.sha256(payloads[0]).hexdigest()
            self.assertEqual(first, f"1 {first_digest} False")
            with self.client(directory, broker.port) as consumer:
                channel = consumer.channel()
                for i, body in enumerate(payloads, 1):
                    delivery, header, actual = channel.basic_get("durable", auto_ack=False)
                    self.assertEqual((actual, header.correlation_id, delivery.redelivered), (body, str(i), i == 1))
                    channel.basic_ack(delivery.delivery_tag)
                self.assertEqual(channel.queue_delete("durable").method.message_count, 0)
            evidence = dict(survived_node_restart=True, forced_consumer_exit=True, first_sha256=first_digest,
                            confirmed_publishes=2, acknowledged_in_order=[1, 2], redelivered=[1], queue_purged=True)
            if args.evidence:
                store(args.evidence, "rabbit-persistence.json", evidence)
        finally:
            self.assertTrue(broker.stop())

    def test_one_hundred_handler_receipts_in_each_direction(self):
        for direction in ("cpp_to_java", "java_to_cpp"):
            with self.subTest(direction=direction):
                attempt = self.attempt(direction=direction, rate=10, seconds=10, warmup=2, drain=5)
                outcome = attempt.execute()
                self.keep(attempt)
                self.assertEqual(outcome["status"], "complete", outcome)
                report = verify_attempt(attempt.path)
                self.assertEqual((report["planned"], report["acknowledged"], report["duplicates"]), ("100", "100", "0"))


class NatsModes(AgentCase):
    def test_handler_bounds_and_wire_response(self):
        async def exercise(attempt, durable):
            client = await self.client(attempt)
            request = attempt.broker.topic + '.request'
            response = attempt.broker.topic + '.response'
            try:
                if durable:
                    publisher = client.jetstream()
                    reader = await publisher.pull_subscribe_bind(stream='RESPONSES', durable='CPP')
                else:
                    publisher = client
                    reader = await client.subscribe(response)
                    await client.flush()
                raw, expected = alert_rpc(attempt.attempt_id, 5)
                examples = [(1, protobuf_request(attempt.attempt_id, version=2)), (2, b'\x08\x80'),
                            (3, protobuf_request(attempt.attempt_id, 1048577, snapshot=3)),
                            (4, protobuf_request(attempt.attempt_id, 1048576, snapshot=4)), (5, raw)]
                for sequence, body in examples:
                    await publisher.publish(request, body, headers={'Snapshot': str(sequence)})
                for sequence in (4, 5):
                    if durable:
                        message, = await reader.fetch(1, timeout=4)
                        await message.ack_sync()
                    else:
                        message = await reader.next_msg(timeout=4)
                    self.assertEqual(message.headers['Snapshot'], str(sequence))
                    if sequence == 4:
                        self.assertIn(attempt.attempt_id.encode(), message.data)
                    else:
                        self.assertEqual(message.data, expected)
            finally:
                await client.close()

        for profile in ('nats-core', 'nats-jetstream'):
            with self.subTest(profile=profile):
                attempt = self.attempt(profile=profile, warmup=2, rate=8)
                with attempt:
                    attempt.prepare()
                    asyncio.run(exercise(attempt, profile == 'nats-jetstream'))
                    peer = attempt.peers['java']
                    peer.send('drop')
                    self.assertEqual(peer.receive(time.monotonic() + 8), 'disconnected')
                    observed = rows(attempt.work / 'java/handler.jsonl')
                    self.assertEqual([row['snapshot'] for row in observed], ['4', '5'])
                    self.assertEqual(observed[0]['request_bytes'], '1048576')
                    store(attempt.path, 'nats-boundaries.json', {'profile': profile, 'handler_rows': observed})
                    attempt._both('stop', 'stopped')
                    attempt.stop('cancelled')
                self.keep(attempt)

    def test_one_hundred_handler_receipts_for_each_profile_and_direction(self):
        for profile in ('nats-core', 'nats-jetstream'):
            for direction in ('cpp_to_java', 'java_to_cpp'):
                with self.subTest(profile=profile, direction=direction):
                    attempt = self.attempt(profile=profile, direction=direction, rate=10, seconds=10, warmup=2, drain=5)
                    outcome = attempt.execute()
                    self.keep(attempt)
                    self.assertEqual(outcome['status'], 'complete', outcome)
                    report = verify_attempt(attempt.path)
                    self.assertEqual((report['planned'], report['acknowledged'], report['duplicates']), ('100', '100', '0'))

    def test_slow_consumer_has_bounded_backpressure(self):
        for profile in ('nats-core', 'nats-jetstream'):
            with self.subTest(profile=profile):
                attempt = self.attempt(profile=profile, warmup=2, rate=1000, drain=12, fault='slow_reader')
                outcome = attempt.execute()
                self.keep(attempt)
                self.assertEqual(outcome['status'], 'complete', outcome)
                report = verify_attempt(attempt.path)
                self.assertEqual(read(attempt.path, 'summary.json')['queue_peak'], 512)
                self.assertGreater(int(report['unsent']), 0)
                self.assertEqual((report['acknowledged'], report['duplicates']), (report['submitted'], '0'))
                delayed, = [entry for entry in rows(attempt.path / 'handler.jsonl') if entry.get('read_pause_ms')]
                self.assertEqual(delayed['read_pause_ms'], 750)

    async def client(self, attempt, *, authenticate=True):
        import nats

        tls = attempt.work / 'tls'
        context = ssl.create_default_context(cafile=str(tls / 'ca.pem'))
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        if authenticate:
            context.load_cert_chain(tls / 'cpp.pem', tls / 'cpp.key')
        return await nats.connect(f'tls://localhost:{attempt.broker.port}', tls=context, tls_handshake_first=True,
                                  allow_reconnect=False, max_reconnect_attempts=0, connect_timeout=2)

    def test_independent_client_distinguishes_absence_and_redelivery(self):
        import nats
        from nats.js.api import AckPolicy, DiscardPolicy, RetentionPolicy, StorageType, StreamConfig, ConsumerConfig

        async def exercise(attempt, durable):
            with self.assertRaises((nats.errors.NoServersError, ssl.SSLError)):
                await self.client(attempt, authenticate=False)
            subject = attempt.broker.topic + '.audit'
            sender = await self.client(attempt)
            first = await self.client(attempt)
            second = None
            try:
                if not durable:
                    await sender.publish(subject, b'absent')
                    await sender.flush()
                    subscribed = await first.subscribe(subject)
                    await first.flush()
                    with self.assertRaises(nats.errors.TimeoutError):
                        await subscribed.next_msg(timeout=.25)
                    await sender.publish(subject, b'present')
                    self.assertEqual((await subscribed.next_msg(timeout=2)).data, b'present')
                    await first.close()
                    await sender.publish(subject, b'disconnected')
                    await sender.flush()
                    second = await self.client(attempt)
                    subscribed = await second.subscribe(subject)
                    await second.flush()
                    with self.assertRaises(nats.errors.TimeoutError):
                        await subscribed.next_msg(timeout=.25)
                    await sender.publish(subject, b'reconnected')
                    self.assertEqual((await subscribed.next_msg(timeout=2)).data, b'reconnected')
                    return {'sent_while_absent': 2, 'delivered_while_present': 2, 'persisted': False}

                jet = sender.jetstream()
                # The idle runner has reserved the full storage budget for its two streams.
                # Release its unused response stream before creating the independent probe.
                await jet.delete_stream('RESPONSES')
                await jet.add_stream(StreamConfig(name='AUDIT', subjects=[subject], storage=StorageType.FILE,
                                                  retention=RetentionPolicy.WORK_QUEUE, discard=DiscardPolicy.NEW,
                                                  max_msgs=2, max_bytes=1024**2, num_replicas=1))
                saved = await jet.publish(subject, b'persisted', headers={'Nats-Msg-Id': 'one'})
                duplicate = await jet.publish(subject, b'persisted', headers={'Nats-Msg-Id': 'one'})
                later = await jet.publish(subject, b'next', headers={'Nats-Msg-Id': 'two'})
                self.assertEqual((saved.seq, duplicate.seq, duplicate.duplicate, later.seq), (1, 1, True, 2))
                with self.assertRaises(nats.js.errors.APIError):
                    await jet.publish(subject, b'overflow', headers={'Nats-Msg-Id': 'three'})
                await jet.add_consumer('AUDIT', ConsumerConfig(durable_name='CHECKER', ack_policy=AckPolicy.EXPLICIT,
                                                            ack_wait=1, max_ack_pending=1, filter_subject=subject))
                subscribed = await first.jetstream().pull_subscribe_bind(durable='CHECKER', stream='AUDIT')
                before, = await subscribed.fetch(1, timeout=2)
                self.assertEqual((before.data, before.metadata.num_delivered), (b'persisted', 1))
                await first.close()
                second = await self.client(attempt)
                subscribed = await second.jetstream().pull_subscribe_bind(durable='CHECKER', stream='AUDIT')
                redelivery, = await subscribed.fetch(1, timeout=4)
                self.assertEqual((redelivery.data, redelivery.metadata.sequence.stream, redelivery.metadata.num_delivered),
                                 (b'persisted', 1, 2))
                await redelivery.ack_sync()
                last, = await subscribed.fetch(1, timeout=2)
                self.assertEqual((last.data, last.metadata.sequence.stream), (b'next', 2))
                await last.ack_sync()
                self.assertEqual((await jet.stream_info('AUDIT')).state.messages, 0)
                return {'confirmed_publications': [1, 2], 'deduplicated': 1, 'rejected': 1, 'redelivered': [1],
                        'acknowledged': [1, 2], 'persisted': True}
            finally:
                if second:
                    await second.close()
                if not first.is_closed:
                    await first.close()
                await sender.close()

        for profile in ('nats-core', 'nats-jetstream'):
            with self.subTest(profile=profile):
                attempt = self.attempt(profile=profile, warmup=2, rate=8)
                with attempt:
                    attempt.prepare()
                    evidence = asyncio.run(exercise(attempt, profile == 'nats-jetstream'))
                    store(attempt.path, 'nats-independent-client.json', evidence | {'cert_required': True})
                    attempt._both('stop', 'stopped')
                    attempt.stop('cancelled')
                self.keep(attempt)


class KafkaOrdered(AgentCase):
    def test_one_hundred_handler_receipts_in_each_direction(self):
        for direction in ("cpp_to_java", "java_to_cpp"):
            with self.subTest(direction=direction):
                attempt = self.attempt(direction=direction, rate=10, seconds=10, warmup=2, drain=5)
                outcome = attempt.execute()
                self.keep(attempt)
                self.assertEqual(outcome["status"], "complete", outcome)
                report = verify_attempt(attempt.path)
                self.assertEqual((report["planned"], report["acknowledged"], report["duplicates"]), ("100", "100", "0"))

    def test_slow_consumer_has_bounded_backpressure(self):
        attempt = self.attempt(warmup=2, rate=1000, drain=12, fault="slow_reader")
        outcome = attempt.execute()
        self.keep(attempt)
        self.assertEqual(outcome["status"], "complete", outcome)
        report = verify_attempt(attempt.path)
        self.assertEqual(read(attempt.path, "summary.json")["queue_peak"], 512)
        self.assertGreater(int(report["unsent"]), 0)
        self.assertEqual((report["acknowledged"], report["duplicates"]), (report["submitted"], "0"))
        delayed, = [entry for entry in rows(attempt.path / "handler.jsonl") if entry.get("read_pause_ms")]
        self.assertEqual(delayed["read_pause_ms"], 750)

    def options(self, attempt):
        tls = attempt.work / "tls"
        return {"bootstrap.servers": f"localhost:{attempt.broker.port}", "security.protocol": "SSL",
                "broker.address.family": "v4", "socket.nagle.disable": True,
                "ssl.ca.location": str(tls / "ca.pem"), "socket.timeout.ms": 4000,
                "ssl.certificate.location": str(tls / "cpp.pem"), "ssl.key.location": str(tls / "cpp.key")}

    def test_tls_boundaries_and_consumer_restart_from_committed_offset(self):
        from confluent_kafka import Consumer, KafkaException, OFFSET_STORED, Producer, TopicPartition
        from confluent_kafka.admin import AdminClient

        attempt = self.attempt(warmup=2, rate=8)
        with attempt:
            attempt.prepare()
            options = self.options(attempt)
            admin = AdminClient({key: value for key, value in options.items()
                                 if key not in ("ssl.certificate.location", "ssl.key.location")})
            with self.assertRaises(KafkaException):
                admin.list_topics(timeout=2)
            producer = Producer(options | {"acks": "all", "enable.idempotence": True, "batch.num.messages": 1,
                                           "message.max.bytes": 1024**2 + 4096})
            request = attempt.broker.topic + ".request"
            response = attempt.broker.topic + ".response"
            sent, received, lags = [], [], []

            def publish(sequence, body):
                offsets = []

                def delivered(error, record):
                    self.assertIsNone(error)
                    self.assertEqual((record.key(), record.partition()), (b"lab", 0))
                    offsets.append(record.offset())

                producer.produce(request, key=b"lab", value=body, partition=0,
                                 headers={"snapshot": str(sequence).encode()}, on_delivery=delivered)
                self.assertEqual(producer.flush(6), 0)
                offset, = offsets
                sent.append(offset)

            def consumer():
                instance = Consumer(options | {"group.id": attempt.broker.topic + ".restart-test",
                                               "enable.auto.commit": False, "enable.auto.offset.store": False,
                                               "auto.offset.reset": "earliest"})
                instance.assign([TopicPartition(response, 0, OFFSET_STORED)])
                return instance

            expected = []
            publish(1, protobuf_request(attempt.attempt_id, version=2))
            publish(2, protobuf_request(attempt.attempt_id, 1048577, snapshot=2))
            publish(3, protobuf_request(attempt.attempt_id, 1048576, snapshot=3))
            for sequence in (4, 5):
                raw, reply = alert_rpc(attempt.attempt_id, sequence)
                expected.append(reply)
                publish(sequence, raw)
            publish(5, alert_rpc(attempt.attempt_id, 5)[0])
            publish(6, b"\x08")

            def receive(instance, offset, sequence):
                record = instance.poll(6)
                self.assertIsNotNone(record)
                self.assertIsNone(record.error())
                self.assertEqual((record.key(), record.partition(), record.offset()), (b"lab", 0, offset))
                self.assertEqual(dict(record.headers())["snapshot"], str(sequence).encode())
                received.append(record.offset())
                return record

            first = consumer()
            try:
                initial = receive(first, 0, 3)
                self.assertIn(attempt.attempt_id.encode(), initial.value())
                first.commit(message=initial, asynchronous=False)
                self.assertEqual(receive(first, 1, 4).value(), expected[0])
                self.assertEqual(receive(first, 2, 5).value(), expected[1])
                self.assertEqual(receive(first, 3, 5).value(), expected[1])
            finally:
                first.close()
            second = consumer()
            try:
                for offset, sequence in ((1, 4), (2, 5), (3, 5)):
                    current = receive(second, offset, sequence)
                    self.assertEqual(current.value(), expected[sequence - 4])
                    committed, = second.commit(message=current, asynchronous=False)
                    self.assertEqual(committed.offset, offset + 1)
                    _, end = second.get_watermark_offsets(TopicPartition(response, 0), timeout=4)
                    lags.append(end - committed.offset)
            finally:
                second.close()
            self.assertEqual(sent, list(range(7)))
            self.assertEqual(received, [0, 1, 2, 3, 1, 2, 3])
            self.assertEqual(lags, [2, 1, 0])
            java = attempt.peers["java"]
            java.send("drop")
            self.assertEqual(java.receive(time.monotonic() + 8), "disconnected")
            attempt._both("stop", "stopped")
            attempt.stop("cancelled")
            handled = rows(attempt.work / "java/handler.jsonl")
            observed = [row for block in (attempt.work / "java").glob("block-*.jsonl") for row in rows(block)]
            self.assertEqual([(row["sequence"], row["duplicate"]) for row in observed],
                             [("4", False), ("5", False), ("5", True)])
            self.assertEqual([row["snapshot"] for row in handled], ["3", "4", "5", "5"])
            self.assertEqual(handled[0]["request_bytes"], "1048576")
            store(attempt.path, "kafka-consumer-restart.json", {"request_offsets": sent, "response_offsets": received,
                  "lag_after_commit": lags, "cert_required": True, "handler_rows": handled, "observations": observed})
        self.keep(attempt)


class QuicStreams(AgentCase):
    def test_slow_telemetry_stream_does_not_hold_commands(self):
        from aioquic.asyncio import connect
        from aioquic.quic.configuration import QuicConfiguration

        attempt = self.attempt(warmup=2, rate=8, command=True, fault="slow")
        with attempt:
            attempt.prepare()
            credentials = attempt.work / "tls"
            port = attempt.peers["java"].port

            def configuration(*, authenticate=True):
                value = QuicConfiguration(is_client=True, alpn_protocols=["kohmar/q1"], idle_timeout=4.0)
                value.load_verify_locations(cafile=str(credentials / "ca.pem"))
                if authenticate:
                    value.load_cert_chain(str(credentials / "device.pem"), str(credentials / "device.key"))
                return value

            async def exchange(client, lane, body, declared=None):
                reader, writer = await client.create_stream()
                stream = writer.get_extra_info("stream_id")
                start = time.monotonic_ns()
                writer.write(struct.pack(">BI", lane, len(body) if declared is None else declared) + body)
                writer.write_eof()
                response = await asyncio.wait_for(reader.read(), timeout=2)
                if not response:
                    return stream, b"", time.monotonic_ns() - start
                self.assertEqual(struct.unpack_from(">BI", response), (lane, len(response) - 5))
                return stream, response[5:], time.monotonic_ns() - start

            async def exercise():
                async with connect("127.0.0.1", port, configuration=configuration()) as client:
                    telemetry, expected = alert_rpc(attempt.attempt_id, 1)
                    delayed = asyncio.create_task(exchange(client, 1, telemetry))
                    await asyncio.sleep(.075)
                    self.assertFalse(delayed.done())
                    command = await exchange(client, 2, protobuf_request(attempt.attempt_id, snapshot=2))
                    self.assertIn(b"235cd369-ec49-4ec6-90df-067bcc63d392", command[1])
                    self.assertFalse(delayed.done())
                    observed = await delayed
                    self.assertEqual(observed[1], expected)
                    self.assertNotEqual(command[0], observed[0])
                    self.assertGreaterEqual(observed[2], 320_000_000)
                    self.assertLess(command[2], observed[2])
                    maximum = protobuf_request(attempt.attempt_id, 1048576, snapshot=3)
                    self.assertIn(attempt.attempt_id.encode(), (await exchange(client, 1, maximum))[1])
                    return dict(telemetry_stream=observed[0], telemetry_ns=observed[2],
                                command_stream=command[0], command_ns=command[2])

            async def negative():
                bad = configuration(authenticate=False)
                try:
                    async with connect("127.0.0.1", port, configuration=bad) as client:
                        result = await exchange(client, 1, protobuf_request(attempt.attempt_id))
                        self.assertEqual(result[1], b"")
                except (ConnectionError, asyncio.TimeoutError):
                    pass
                for name, lane, body, declared in (
                    ("version", 1, protobuf_request(attempt.attempt_id, version=2), None),
                    ("truncated", 1, protobuf_request(attempt.attempt_id), 511),
                    ("oversized", 1, protobuf_request(attempt.attempt_id), 1048577),
                    ("wrong_lane", 2, alert_rpc(attempt.attempt_id, 1)[0], None),
                ):
                    async with connect("127.0.0.1", port, configuration=configuration()) as client:
                        try:
                            result = await exchange(client, lane, body, declared)
                            self.assertEqual(result[1], b"", name)
                        except asyncio.TimeoutError:
                            pass

            observed = asyncio.run(exercise())
            asyncio.run(negative())
            java = attempt.peers["java"]
            java.send("drop")
            self.assertEqual(java.receive(time.monotonic() + 8), "disconnected")
            attempt._both("stop", "stopped")
            attempt.stop("cancelled")
            observed["handler"] = rows(attempt.work / "java/handler.jsonl")
            self.assertEqual([row["lane"] for row in observed["handler"]], ["commands", "telemetry", "telemetry"])
            self.assertEqual(observed["handler"][-1]["request_bytes"], "1048576")
            store(attempt.path, "quic-streams.json", observed)
        self.keep(attempt)
        self.assertTrue((attempt.path / "quic-streams.json").is_file(), read(attempt.path, "result.json"))

    def test_resumed_and_steady_connections_deliver_each_direction(self):
        for direction in ("cpp_to_java", "java_to_cpp"):
            with self.subTest(direction=direction):
                attempt = self.attempt(direction=direction, rate=25, seconds=4, warmup=2, drain=5)
                outcome = attempt.execute()
                self.keep(attempt)
                self.assertEqual(outcome["status"], "complete", outcome)
                report = verify_attempt(attempt.path)
                self.assertEqual((report["planned"], report["acknowledged"], report["duplicates"]), ("100", "100", "0"))
                first, resumed, *_ = rows(attempt.path / "polls.jsonl")
                self.assertEqual((first["quic_phase"], first["resumed"], resumed["quic_phase"], resumed["resumed"]),
                                 ("initial", False, "resumed", True))
                self.assertGreater(int(resumed["handshake_ns"]), 0)
                self.assertGreaterEqual(int(resumed["ticket_wait_ns"]), 0)

    def test_two_hosts_rejected(self):
        with self.assertRaises(Failure):
            self.attempt(placement="two_hosts")

    def test_slow_consumer_bounds_the_producer_queue(self):
        attempt = self.attempt(warmup=2, rate=1000, drain=10, fault="slow_reader")
        outcome = attempt.execute()
        self.keep(attempt)
        self.assertEqual(outcome["status"], "complete", outcome)
        report = verify_attempt(attempt.path)
        self.assertEqual(read(attempt.path, "summary.json")["queue_peak"], 512)
        self.assertGreater(int(report["unsent"]), 0)
        self.assertEqual((report["submitted"], report["duplicates"]), (report["acknowledged"], "0"))


class CurveRouter(AgentCase):
    def test_multiple_identities_limits_and_unreachable_recipient(self):
        import zmq

        sample = REFERENCE["message"](42, 0, 0, "alert", 256)["body"]
        self.assertEqual((sample["alert_id"], sample["label"]), ("13679457532755275413", "Тревога"))
        attempt = self.attempt(warmup=2, rate=8, fault="missing_route")
        rejected = []
        with attempt:
            attempt.prepare()
            keys = attempt.work / "curve"
            address = f"tcp://127.0.0.1:{attempt.peers['java'].port}"
            with zmq.Context() as context:
                def dealer(identity, security="allowlisted"):
                    sock = context.socket(zmq.DEALER)
                    sock.linger = 0
                    sock.immediate = 1
                    sock.sndtimeo = 750
                    sock.rcvtimeo = 5000
                    sock.routing_id = identity.encode()
                    if security != "plain":
                        sock.curve_publickey, sock.curve_secretkey = (
                            zmq.curve_keypair() if security == "unknown" else
                            ((keys / "dealer.pub").read_bytes(), (keys / "dealer.key").read_bytes()))
                        sock.curve_serverkey = (zmq.curve_keypair()[0] if security == "wrong_server"
                                                else (keys / "router.pub").read_bytes())
                    sock.connect(address)
                    return sock

                with dealer("client-a") as a, dealer("client-b") as b:
                    for first in range(1, 9, 2):
                        expected = []
                        for socket_, index in ((a, first), (b, first + 1)):
                            body, reply = alert_rpc(attempt.attempt_id, index)
                            snapshot = struct.pack(">Q", index)
                            socket_.send_multipart([snapshot, body])
                            expected.append((socket_, [snapshot, reply]))
                        for socket_, frames in reversed(expected):
                            self.assertEqual(socket_.recv_multipart(), frames)
                    body = protobuf_request(attempt.attempt_id, 1048576, snapshot=11)
                    a.send_multipart([struct.pack(">Q", 11), body])
                    snapshot, reply = a.recv_multipart()
                    self.assertEqual(snapshot, struct.pack(">Q", 11))
                    self.assertIn(attempt.attempt_id.encode(), reply)
                    for name, envelope in (
                        ("mismatched_snapshot", [struct.pack(">Q", 9), protobuf_request(attempt.attempt_id)]),
                        ("extra_part", [struct.pack(">Q", 1), protobuf_request(attempt.attempt_id), b"extra"]),
                        ("version", [struct.pack(">Q", 1), protobuf_request(attempt.attempt_id, version=2)]),
                    ):
                        a.send_multipart(envelope)
                        self.assertFalse(a.poll(250))
                        rejected.append(name)
                for security in ("plain", "unknown", "wrong_server"):
                    with dealer("client-denied", security) as denied:
                        with self.assertRaises(zmq.Again):
                            denied.send_multipart([struct.pack(">Q", 1), protobuf_request(attempt.attempt_id)])
                        self.assertFalse(denied.poll(100))
                        rejected.append(security)
                with dealer("client-limit") as oversized:
                    oversized.send_multipart([struct.pack(">Q", 12), protobuf_request(attempt.attempt_id, 1048577, snapshot=12)])
                    self.assertFalse(oversized.poll(300))
                    rejected.append("oversized")
                with dealer("client-retry") as retry:
                    body, expected = alert_rpc(attempt.attempt_id, 8)
                    snapshot = struct.pack(">Q", 8)
                    retry.send_multipart([snapshot, body])
                    self.assertEqual(retry.recv_multipart(), [snapshot, expected])

            java = attempt.peers["java"]
            java.send("drop")
            self.assertEqual(java.receive(time.monotonic() + 5), "disconnected")
            attempt._both("stop", "stopped")
            attempt.stop("cancelled")
            observed = rows(attempt.work / "java/handler.jsonl")
            receiver = attempt.work / "java"
            journal = read(receiver, "index.json")
            errors = journal["zmq_errors"]
            receipts = [row for block in journal["blocks"] for row in rows(receiver / block["name"])]
            self.assertEqual(errors, ["unreachable", "snapshot_frame", "multipart", "protocol_version", "body_limit"])
            self.assertEqual(len(observed), 10)
            self.assertEqual((len({row["correlation_id"] for row in receipts}), sum(row["duplicate"] for row in receipts)), (8, 1))
            self.assertEqual({row["routing_id"] for row in observed}, {"client-a", "client-b", "client-retry"})
            self.assertEqual([row["request_bytes"] for row in observed if row["snapshot"] == "11"], ["1048576"])
            store(attempt.path, "zmq-routing.json", {"pattern": "router-dealer", "security": "curve", "hwm": 8,
                  "body_limit": 1048576, "linger_ms": 0, "route_error": "EHOSTUNREACH", "rejected": rejected,
                  "errors": errors, "rows": observed, "receipts": receipts})
        self.keep(attempt)
        self.assertTrue((attempt.path / "zmq-routing.json").is_file(), read(attempt.path, "result.json"))

    def test_primary_in_both_directions(self):
        for direction in ("cpp_to_java", "java_to_cpp"):
            with self.subTest(direction=direction):
                attempt = self.attempt(direction=direction, rate=25, seconds=4, warmup=2, drain=5)
                outcome = attempt.execute()
                self.keep(attempt)
                self.assertEqual(outcome["status"], "complete", outcome)
                report = verify_attempt(attempt.path)
                self.assertEqual((report["planned"], report["acknowledged"], report["duplicates"]), ("100", "100", "0"))

    def test_slow_consumer_bounds_the_producer_queue(self):
        attempt = self.attempt(warmup=2, rate=1000, drain=10, fault="slow_reader")
        outcome = attempt.execute()
        self.keep(attempt)
        self.assertEqual(outcome["status"], "complete", outcome)
        summary = read(attempt.path, "summary.json")
        report = verify_attempt(attempt.path)
        self.assertEqual(summary["queue_peak"], 512)
        self.assertGreater(int(report["unsent"]), 0)
        self.assertEqual(report["submitted"], report["acknowledged"])
        self.assertEqual(report["duplicates"], "0")
        slow, = [row for row in rows(attempt.path / "handler.jsonl") if row.get("read_pause_ms")]
        self.assertEqual(slow["read_pause_ms"], 750)
        self.assertTrue(any(int(row["response_ns"]) >= 650_000_000 for row in rows(attempt.path / "polls.jsonl")))

    def test_placement_and_incompatible_settings_rejected(self):
        with self.assertRaises(Failure):
            self.attempt(placement="two_hosts")
        with self.assertRaises(ValueError):
            self.attempt(controls={"security": "mtls12"})


class UnaryRpc(AgentCase):
    route = "/kohmar.transport.v1.ExchangeUnary/Transfer"

    def channel(self, attempt, *, authenticated=True):
        import grpc
        credentials = attempt.work / "tls"
        creds = grpc.ssl_channel_credentials((credentials / "ca.pem").read_bytes(),
                                             (credentials / "device.key").read_bytes() if authenticated else None,
                                             (credentials / "device.pem").read_bytes() if authenticated else None)
        return grpc.secure_channel(f"127.0.0.1:{attempt.peers['java'].port}", creds, options=[("grpc.enable_retries", 0)])

    def stop_probe(self, attempt):
        java = attempt.peers["java"]
        java.send("drop")
        self.assertEqual(java.receive(time.monotonic() + 5), "disconnected")
        attempt._both("stop", "stopped")
        attempt.stop("cancelled")
        return rows(attempt.work / "java/handler.jsonl")

    def test_exact_unary_boundaries_and_client_authentication(self):
        import grpc
        attempt = self.attempt(warmup=2)
        with attempt:
            attempt.prepare()
            empty = protobuf_request(attempt.attempt_id)
            with self.channel(attempt, authenticated=False) as channel, self.assertRaises(grpc.RpcError) as rejected:
                channel.unary_unary(self.route)(empty, timeout=4)
            self.assertIn(rejected.exception.code(), (grpc.StatusCode.UNAVAILABLE, grpc.StatusCode.UNAUTHENTICATED))
            with self.channel(attempt) as channel:
                call = channel.unary_unary(self.route)
                for data, code in ((protobuf_request(attempt.attempt_id, 1048577), grpc.StatusCode.RESOURCE_EXHAUSTED),
                                   (protobuf_request(attempt.attempt_id, version=2), grpc.StatusCode.ABORTED),
                                   (empty[:-1], grpc.StatusCode.INTERNAL)):
                    with self.assertRaises(grpc.RpcError) as rejected:
                        call(data, timeout=4)
                    self.assertEqual(rejected.exception.code(), code)
                with self.assertRaises(grpc.RpcError) as stream:
                    list(channel.stream_stream("/kohmar.transport.v1.Exchange/Transfer")(iter([empty]), timeout=4))
                self.assertEqual(stream.exception.code(), grpc.StatusCode.UNIMPLEMENTED)
                for request in (protobuf_request(attempt.attempt_id, 1048576), empty):
                    self.assertIn(attempt.attempt_id.encode(), call(request, timeout=5))
            frames = self.stop_probe(attempt)
            self.assertEqual([x["request_bytes"] for x in frames], ["1048576", str(len(empty))])
            self.assertNotEqual(frames[0]["session"], frames[1]["session"])
            self.assertEqual(frames[0]["client_port"], frames[1]["client_port"])
            store(attempt.path, "unary-boundaries.json", {"handler": frames, "stream_status": stream.exception.code().name})
        self.keep(attempt)
        self.assertTrue((attempt.path / "unary-boundaries.json").is_file())

    def test_sequential_and_four_parallel_actual_receipts(self):
        for parallel in (1, 4):
            with self.subTest(parallel=parallel):
                attempt = self.attempt(rate=8, warmup=2, fault="slow")
                with attempt:
                    attempt.prepare()
                    frames = [alert_rpc(attempt.attempt_id, index) for index in range(1, 9)]
                    durations = []
                    with self.channel(attempt) as channel:
                        call = channel.unary_unary(self.route)
                        self.assertIn(attempt.attempt_id.encode(), call(protobuf_request(attempt.attempt_id), timeout=4))
                        for offset in range(0, len(frames), parallel):
                            started = time.monotonic_ns()
                            jobs = [(call.future(body, timeout=5), expected) for body, expected in frames[offset:offset + parallel]]
                            for future, expected in jobs:
                                self.assertEqual(future.result(), expected)
                            durations.append(time.monotonic_ns() - started)
                    stack = self.stop_probe(attempt)
                    receipts = stack[1:]
                    self.assertEqual(sorted(int(row["snapshot"]) for row in receipts), list(range(1, 9)))
                    self.assertEqual(len({row["client_port"] for row in stack}), 1)
                    markers = [(int(row[name]), delta) for row in receipts
                               for name, delta in (("rpc_admitted_ns", 1), ("rpc_finished_ns", -1))]
                    active = peak = 0
                    for _, delta in sorted(markers):
                        active += delta
                        peak = max(active, peak)
                    self.assertEqual(active, 0)
                    self.assertEqual(peak, 1 if parallel == 1 else 4)
                    store(attempt.path, "unary-concurrency.json", {"parallel": parallel, "peak": peak, "batch_ns": durations,
                          "exact_receipts": len(receipts), "handler": receipts})
                self.keep(attempt)
                self.assertTrue((attempt.path / "unary-concurrency.json").is_file())

    def test_per_call_deadline_then_explicit_same_id_retry(self):
        attempt = self.attempt(fault="deadline", warmup=2, drain=5)
        outcome = attempt.execute()
        self.assertEqual((outcome["status"], outcome["reason"], outcome["clean"]), ("failed", "mismatch", True))
        polls = rows(attempt.path / "polls.jsonl")
        expired, = [row for row in polls if row["rpc_status"] == 4]
        self.assertEqual(expired["deadline_ms"], 350)
        self.assertFalse(expired["acknowledged"])
        self.assertTrue(all(row["library_retries"] == 0 for row in polls))
        self.assertTrue(any(row["acknowledged"] and row.get("pending_id") == expired["pending_id"]
                            and row["channel"] == expired["channel"] for row in polls))
        report = read(attempt.path, "report.json")
        self.assertEqual((report["acknowledged"], report["duplicates"], report["transmissions"]), ("3", "0", "4"))
        self.keep(attempt)

    def test_primary_profiles_in_both_directions(self):
        for profile in ("unary-reuse", "unary-cold"):
            for direction in ("cpp_to_java", "java_to_cpp"):
                with self.subTest(profile=profile, direction=direction):
                    rate = 10 if profile == "unary-cold" else 25
                    attempt = self.attempt(profile=profile, direction=direction, rate=rate, seconds=100 // rate, warmup=2, drain=10)
                    outcome = attempt.execute()
                    self.keep(attempt)
                    self.assertEqual(outcome["status"], "complete", outcome)
                    report = verify_attempt(attempt.path)
                    self.assertEqual((report["planned"], report["acknowledged"], report["duplicates"]), ("100", "100", "0"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--cpp", type=Path, required=True)
    parser.add_argument("--jar", type=Path, required=True)
    parser.add_argument("--adapter", choices=("T01", "T02", "T03", "T04", "T14", "T15", "T16", "T17", "T18", "T19", "T20", "T21", "T22", *RPC_ADAPTERS), default="T01")
    parser.add_argument("--placement", choices=("same_host", "two_hosts"), default="same_host")
    parser.add_argument("--evidence", type=Path, default=os.environ.get("KOHMAR_TRANSPORT_EVIDENCE"))
    args, remaining = parser.parse_known_args()
    default = {"T13": "GrpcUnix", "T14": "HttpsLongPoll", "T15": "SseRest", "T16": "TlsTcp", "T17": "UnaryRpc",
               "T18": "CurveRouter", "T19": "QuicStreams", "T20": "RabbitMq", "T21": "KafkaOrdered", "T22": "NatsModes"}.get(args.adapter, "Transport")
    unittest.main(argv=[sys.argv[0], *remaining], defaultTest=default, verbosity=2)
