"""Run local IPC and lifecycle checks against an isolated pair of agents."""

import argparse
from contextlib import suppress
import hashlib
import json
import os
import shutil
import socket
import stat
import struct
import sys
import tempfile
import unittest
from pathlib import Path

from test_transport_agents import protobuf_request

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from check_transport import verify_attempt  # noqa: E402
from interaction.peer import Failure  # noqa: E402
from interaction.t01 import PollAttempt, read, rows  # noqa: E402


def frame(body):
    return struct.pack(">I", len(body)) + body


def json_request(attempt, length=0, version=1):
    prefix = json.dumps({"version": version, "device_id": "lab", "boot_id": attempt,
                         "snapshot_sequence": "1", "events": [], "results": []}, separators=(",", ":")).encode()
    prefix = prefix[:-1] + ',"observed_at":"Ж🙂'.encode()
    suffix = b'"}'
    return prefix + (b"x" * (length - len(prefix) - len(suffix)) if length else b"") + suffix


class LocalTransport(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)

    def attempt(self, **options):
        defaults = dict(adapter=args.adapter, seconds=1, rate=4, warmup=2, drain=4, cooldown=0)
        return PollAttempt(self.directory, args.cpp, args.jar, **(defaults | options))

    def keep(self, attempt):
        self.assertFalse(attempt.quarantined())
        self.assertFalse(attempt.work.exists())
        if args.evidence:
            shutil.copytree(attempt.path, args.evidence / attempt.attempt_id)

    def test_both_directions_confirm_all_messages_and_reject_changed_evidence(self):
        for direction, rate in (("cpp_to_java", 10), ("java_to_cpp", 2)):
            attempt = self.attempt(direction=direction, rate=rate, seconds=100 // rate)
            result = attempt.execute()
            self.keep(attempt)
            self.assertEqual(result["status"], "complete", result)
            report = verify_attempt(attempt.path)
            self.assertEqual([report[k] for k in ("planned", "submitted", "delivered", "acknowledged")], ["100"] * 4)
            self.assertEqual(report["duplicates"], "0")
            self.assertEqual(report["reordered"], "0")
            receiver = "java" if direction == "cpp_to_java" else "cpp"
            self.reject_changed_evidence(attempt.path, receiver)

    def reject_changed_evidence(self, folder, receiver):
        for mutation in ("generation", "ack_level", "payload_sha256"):
            altered = self.directory / (folder.name + "-" + mutation)
            shutil.copytree(folder, altered)
            self.addCleanup(shutil.rmtree, altered, ignore_errors=True)
            role = receiver if mutation != "ack_level" else "cpp" if receiver == "java" else "java"
            directory = altered / role
            index = read(directory, "index.json")
            block = directory / index["blocks"][0]["name"]
            records = rows(block)
            records[0][mutation] = {"generation": 2, "ack_level": "local", "payload_sha256": "0" * 64}[mutation]
            content = b"".join((json.dumps(row) + "\n").encode() for row in records)
            block.write_bytes(content)
            index["blocks"][0].update(bytes=len(content), sha256=hashlib.sha256(content).hexdigest())
            (directory / "index.json").write_text(json.dumps(index))
            with self.assertRaises(ValueError):
                verify_attempt(altered)
            shutil.rmtree(altered)

    def test_read_boundaries_and_next_session(self):
        attempt = self.attempt()
        with attempt:
            attempt.prepare()
            path = attempt.work / "ipc.sock"
            self.assertTrue(stat.S_ISSOCK(path.stat().st_mode))
            self.assertEqual(path.stat().st_uid, os.geteuid())
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

            def connect():
                peer = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                peer.settimeout(5)
                peer.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1024)
                peer.connect(str(path))
                return peer

            def response(stream):
                (size,) = struct.unpack(">I", stream.read(4))
                self.assertIn(size, range(1, 1048577))
                self.assertEqual(len(stream.read(size)), size)

            request = json_request if args.adapter == "T12" else protobuf_request
            good = frame(request(attempt.attempt_id))
            for incomplete in (good[:3], good[:-1]):
                with connect() as peer:
                    peer.sendall(incomplete)
                    peer.shutdown(socket.SHUT_WR)
                    self.assertEqual(peer.recv(1), b"")
            invalid_frames = [b"\0" * 4, struct.pack(">I", 1048577), frame(request(attempt.attempt_id, version=2))]
            if args.adapter == "T12":
                document = request(attempt.attempt_id)
                invalid_frames.extend((frame(b'{"version":1,' + document[1:]),
                                       frame(document.replace("Ж🙂".encode(), b"\xff"))))
            for invalid in invalid_frames:
                with connect() as peer, suppress(BrokenPipeError, ConnectionResetError):
                    peer.sendall(invalid)
                    self.assertEqual(peer.recv(1), b"")

            with connect() as peer, peer.makefile("rb") as stream:
                for index in range(4):
                    peer.sendall(good[index:index + 1])
                peer.sendall(good[4:] + good)
                response(stream)
                response(stream)
                peer.sendall(frame(request(attempt.attempt_id, 1048576)))
                response(stream)
            attempt._both("stop", "stopped")
            attempt.stop("ok")
        self.keep(attempt)
        result = read(attempt.path, "result.json")
        self.assertEqual(result["status"], "complete", result)
        repeated = self.attempt(generation=2)
        result = repeated.execute()
        self.keep(repeated)
        self.assertEqual(result["status"], "complete", result)
        self.assertEqual(result["generation"], 2)
        self.assertEqual(verify_attempt(repeated.path)["acknowledged"], "4")

    def test_busy_path_preserves_existing_entry(self):
        attempt = self.attempt()
        channel = "ring" if args.adapter == "T07" else "socket"
        owner = attempt.work / ("ipc.sock" if channel == "socket" else "ipc.ring")
        with attempt:
            owner.write_bytes(b"occupied")
            reason = channel + "_occupied"
            with self.assertRaisesRegex(Failure, "^" + reason + "$"):
                attempt.prepare()
            attempt.stop(reason)
        self.assertEqual(owner.read_bytes(), b"occupied")
        self.assertTrue(attempt.quarantined())
        result = read(attempt.path, "result.json")
        self.assertFalse(result["clean"])
        self.assertEqual(result["agents"]["java"]["channel_error"], reason)
        self.assertFalse(result["processes"])
        self.assertFalse(attempt.reconcile())
        owner.unlink()
        self.assertTrue(attempt.reconcile())
        self.keep(attempt)

    def test_cleanup_preserves_replaced_channel(self):
        attempt = self.attempt()
        channel = attempt.work / ("ipc.ring" if args.adapter == "T07" else "ipc.sock")
        original = attempt.work / "original"
        with attempt:
            attempt.prepare()
            channel.rename(original)
            channel.write_bytes(b"replacement")
            attempt.stop("cancelled")
        self.assertEqual(channel.read_bytes(), b"replacement")
        self.assertTrue(original.exists())
        self.assertTrue(attempt.quarantined())
        result = read(attempt.path, "result.json")
        self.assertEqual(result["agents"]["java"]["channel_error"], "channel_owner_unverified")
        channel.unlink()
        original.rename(channel)
        self.assertTrue(attempt.reconcile())
        self.keep(attempt)

    def test_lost_reply_preserves_id_and_prevents_duplicate_effect(self):
        for fault in ("before", "after"):
            attempt = self.attempt(fault=fault, drain=6)
            result = attempt.execute()
            self.keep(attempt)
            self.assertEqual(result["status"], "failed", result)
            summary = read(attempt.path, "summary.json")
            self.assertEqual(summary["report"]["acknowledged"], "4")
            self.assertEqual(summary["report"]["duplicates"], "1" if fault == "after" else "0")
            first = [row for row in rows(attempt.path / "polls.jsonl") if row.get("event_id") == "1-1"]
            self.assertEqual([row["event_send_index"] for row in first], [0, 1])
            self.assertEqual(len({row["event_sha256"] for row in first}), 1)
        restarted = self.attempt(generation=2)
        result = restarted.execute()
        self.keep(restarted)
        self.assertEqual(result["status"], "complete", result)
        self.assertEqual(verify_attempt(restarted.path)["duplicates"], "0")

    def test_slow_reader_exposes_sender_queue_pressure(self):
        attempt = self.attempt(rate=1000, fault="slow_reader", drain=12)
        result = attempt.execute()
        self.keep(attempt)
        self.assertEqual(result["status"], "complete", result)
        report = verify_attempt(attempt.path)
        summary = read(attempt.path, "summary.json")
        self.assertEqual(summary["queue_peak"], 512)
        self.assertTrue(any(row.get("read_pause_ms") == 750 for row in rows(attempt.path / "handler.jsonl")))
        self.assertGreater(int(report["unsent"]), 0)
        self.assertEqual(report["unsent"], summary["dropped"])
        self.assertEqual(report["submitted"], report["acknowledged"])

    def test_expired_reply_is_not_acknowledged(self):
        attempt = self.attempt(fault="deadline", drain=0)
        result = attempt.execute()
        self.keep(attempt)
        self.assertEqual(result["status"], "failed", result)
        report = read(attempt.path, "report.json")
        self.assertEqual(report["acknowledged"], "0")
        self.assertTrue(any(row.get("reason") == "timeout" for row in rows(attempt.path / "polls.jsonl")))

    def test_cancel_while_agents_active_keeps_no_work_files(self):
        attempt = self.attempt()
        result = attempt.execute(lambda: attempt.phase == "warming_up")
        self.keep(attempt)
        self.assertEqual(result["status"], "cancelled", result)
        self.assertFalse((attempt.path / "report.json").is_file())


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--adapter", choices=("T06", "T07", "T12"), default="T06")
    parser.add_argument("--cpp", type=Path, required=True)
    parser.add_argument("--jar", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, default=os.environ.get("KOHMAR_UDS_EVIDENCE"))
    args, tests = parser.parse_known_args()
    unittest.main(argv=[sys.argv[0], *tests], verbosity=2)
