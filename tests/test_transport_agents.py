"""Network acceptance with the private benchmark certificates and agents only."""

import argparse
import http.client
import json
import os
import shutil
import ssl
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from check_transport import REFERENCE, verify_attempt  # noqa: E402
from lab_credentials import issue_certificates  # noqa: E402
from interaction.peer import Failure  # noqa: E402
from interaction.t01 import PollAttempt, read, rows  # noqa: E402


class Transport(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)

    def attempt(self, **options):
        params = dict(seconds=1, rate=3, warmup=1, drain=2, cooldown=0, placement=args.placement)
        return PollAttempt(self.directory, args.cpp, args.jar, "controlled", 100, **(params | options))

    def keep(self, attempt):
        self.assertFalse(attempt.quarantined())
        self.assertFalse((attempt.path / "work").exists())
        self.assertTrue(read(attempt.path, "result.json")["clean"])
        if args.evidence:
            shutil.copytree(attempt.path, args.evidence / attempt.attempt_id)

    def test_delivery(self):
        for direction in ("cpp_to_java", "java_to_cpp"):
            rate = 2 if direction == "java_to_cpp" else 10
            attempt = self.attempt(rate=rate, seconds=100 // rate, direction=direction)
            result = attempt.execute()
            self.keep(attempt)
            self.assertEqual(result["status"], "complete", result)
            report = verify_attempt(attempt.path)
            self.assertEqual([report[k] for k in ("planned", "submitted", "delivered", "acknowledged")], ["100"] * 4)
            self.assertEqual(report["duplicates"], "0")

    def test_one_effect_after_lost_reply(self):
        for fault in ("before", "after", "slow"):
            with self.subTest(fault=fault):
                attempt = self.attempt(fault=fault)
                result = attempt.execute()
                self.keep(attempt)
                summary = read(attempt.path, "summary.json")
                self.assertEqual(summary["report"]["acknowledged"], "3")
                self.assertEqual(summary["report"]["duplicates"], "1" if fault == "after" else "0")
                self.assertEqual(summary["max_in_flight"], 1)
                ticks = rows(attempt.path / "polls.jsonl")
                if fault == "slow":
                    self.assertTrue(any(int(t.get("response_ns", 0)) > 300000000 for t in ticks if t["events"]))
                else:
                    self.assertEqual(summary["http_errors"], 1)
                    self.assertEqual(summary["report"]["transmissions"], "4")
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
        following = self.attempt()
        self.assertEqual(following.execute()["status"], "complete")
        self.keep(following)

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

    def test_https_boundaries_and_client_authentication(self):
        attempt = self.attempt(rate=64, placement="same_host")
        with attempt:
            attempt.prepare()
            credentials = attempt.work / "tls"
            port = attempt.peers["java"].port

            def post(body, client=True, trusted=True, media="application/json"):
                context = ssl.create_default_context(cafile=str(credentials / "ca.pem") if trusted else None)
                if client:
                    context.load_cert_chain(credentials / "device.pem", credentials / "device.key")
                connection = http.client.HTTPSConnection("127.0.0.1", port, context=context, timeout=5)
                try:
                    connection.request("POST", "/device/v1/exchange", body, {"Content-Type": media})
                    response = connection.getresponse()
                    response.read()
                    return response.status
                finally:
                    connection.close()

            base = dict(version=1, boot_id=attempt.attempt_id, device_id="lab", snapshot_sequence="1", events=[], results=[])
            empty = json.dumps(base).encode()
            for options in (dict(client=False), dict(trusted=False)):
                with self.assertRaises((ssl.SSLError, http.client.RemoteDisconnected, ConnectionResetError)):
                    post(empty, **options)
            self.assertEqual(post(empty, media="text/plain"), 415)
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
            attempt._both("stop", "stopped")
            attempt.stop("cancelled")
        self.keep(attempt)
        self.assertEqual(read(attempt.path, "result.json")["reason"], "cancelled")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--cpp", type=Path, required=True)
    parser.add_argument("--jar", type=Path, required=True)
    parser.add_argument("--placement", choices=("same_host", "two_hosts"), default="same_host")
    parser.add_argument("--evidence", type=Path, default=os.environ.get("KOHMAR_TRANSPORT_EVIDENCE"))
    args, remaining = parser.parse_known_args()
    unittest.main(argv=[sys.argv[0], *remaining], verbosity=2)
