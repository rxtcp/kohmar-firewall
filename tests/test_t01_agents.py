"""End-to-end mTLS tests for poll-v1 and controlled T01 profiles."""

import argparse
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from interaction.t01 import PollAttempt  # noqa: E402


class T01(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)

    def series(self, profile, period, **options):
        run = PollAttempt(self.directory, args.cpp.resolve(), args.jar.resolve(), profile, period, **options)
        result = run.execute()
        self.assertTrue(result["clean"])
        if os.environ.get("KOHMAR_T01_EVIDENCE"):
            shutil.copytree(run.path, Path(os.environ["KOHMAR_T01_EVIDENCE"]) / run.attempt_id)
        self.assertEqual(result["status"], "complete", result)
        self.assertFalse(any(run.path.rglob("*.key")))
        self.assertFalse(any(run.path.rglob("*.p12")))
        summary = json.loads((run.path / "summary.json").read_bytes())
        self.assertEqual(summary["level"], "transport")
        self.assertEqual(summary["adapter"], "T01")
        self.assertEqual(summary["profile"], profile)
        self.assertEqual(summary["poll_ms"], period)
        self.assertEqual(summary["kind"], "agents-mtls")
        ticks = [json.loads(row) for row in (run.path / "polls.jsonl").read_bytes().splitlines()]
        self.assertEqual(ticks[0]["events"], 0)
        self.assertGreater(int(ticks[0]["tcp_ns"]), 0)
        self.assertGreater(int(ticks[0]["tls_ns"]), 0)
        self.assertEqual(ticks[0]["http"], "HTTP/1.1")
        self.assertTrue(any(t["reused"] for t in ticks[1:]))
        self.assertTrue(all(0 <= t["events"] <= 64 for t in ticks))
        self.assertEqual(summary["http_requests"], len(ticks))
        self.assertEqual(summary["max_in_flight"], 1)
        self.assertEqual(summary["request_bytes"], str(sum(int(t["request_bytes"]) for t in ticks)))
        self.assertEqual(summary["response_bytes"], str(sum(int(t["response_bytes"]) for t in ticks)))
        self.assertTrue(summary["bytes_match"])
        self.assertTrue(summary["report"]["valid"])
        return summary, ticks

    def test_registered_profile_reproduces_both_100_message_inputs(self):
        example = json.loads((ROOT / "contracts/benchmark/v1/manifest.json").read_bytes())
        for i in range(2):
            with self.subTest(repeat=i):
                summary, ticks = self.series("poll-v1", 2000, repeat=i)
                self.assertEqual(summary["inputs_sha256"], example["runs"][i]["inputs_sha256"])
                self.assertEqual(summary["plan_sha256"], example["plan_sha256"])
                report = summary["report"]
                self.assertEqual((report["planned"], report["submitted"], report["delivered"], report["acknowledged"]),
                                 ("100",) * 4)
                self.assertEqual(report["errors"], "0")
                self.assertEqual(report["rtt"]["count"], 100)
                self.assertIsNone(report["oneWay"]["mean"])
                self.assertGreater(int(summary["wait_max_ns"]), 0)
                self.assertTrue(any(0 < t["events"] < 64 for t in ticks))

    def test_controlled_profiles_only_change_period(self):
        hashes = set()
        for period in (100, 500, 2000):
            with self.subTest(period=period):
                summary, _ = self.series("controlled", period, seconds=2, warmup=1, drain=3, cooldown=0)
                self.assertEqual(summary["report"]["acknowledged"], "20")
                hashes.add(summary["inputs_sha256"])
        self.assertEqual(len(hashes), 1)

    def test_overload_exposes_rejection_and_full_batches(self):
        summary, ticks = self.series("controlled", 2000, rate=1000, seconds=1, warmup=0, drain=3, cooldown=0)
        self.assertTrue(any(t["events"] == 64 for t in ticks))
        self.assertGreater(int(summary["report"]["unsent"]), 0)
        self.assertEqual(summary["report"]["unsent"], summary["dropped"])
        self.assertGreater(int(summary["report"]["notDelivered"]), 0)

    def test_one_synthetic_command_reaches_the_handler(self):
        summary, _ = self.series("controlled", 500, seconds=2, warmup=1, drain=3, cooldown=0, command=True)
        self.assertTrue(summary["synthetic_handler"])
        self.assertEqual(summary["commands"], 1)

    def test_progress_uses_acknowledged_sequences_not_sends(self):
        observed = []

        class ObservedAttempt(PollAttempt):
            def status(self):
                states = super().status()
                peer = self.peers["cpp"]
                peer.send("progress")
                observed.append(tuple(map(int, peer.receive(time.monotonic() + 5).split())))
                return states

        run = ObservedAttempt(self.directory, args.cpp, args.jar, "controlled", 100, seconds=2, warmup=0, drain=1)
        result = run.execute()
        self.assertEqual(result["status"], "complete", result)
        self.assertEqual(observed[-1], (20, 0))
        self.assertTrue(any(0 < ack < 20 for ack, _ in observed))
        self.assertEqual(observed, sorted(observed))

    def test_default_period_is_immutable(self):
        with self.assertRaises(ValueError):
            PollAttempt(self.directory, args.cpp, args.jar, "poll-v1", 500)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--cpp", type=Path, required=True)
    parser.add_argument("--jar", type=Path, required=True)
    args, remaining = parser.parse_known_args()
    unittest.main(argv=[sys.argv[0], *remaining], verbosity=2)
