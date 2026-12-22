"""End-to-end mTLS tests for poll-v1 and controlled T01 profiles."""

import argparse
import gzip
import hashlib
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

from interaction.t01 import PollAttempt, duration_trace, study_tool  # noqa: E402
from check_transport import verify_attempt  # noqa: E402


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

    def test_payload_warmup_keeps_measured_counts_and_sequence(self):
        summary, ticks = self.series("poll-v1", 2000, rate=4, seconds=2, warmup=4, drain=5, cooldown=0)
        self.assertTrue(any(tick["phase"] == "warmup" and tick["events"] > 0 for tick in ticks))
        self.assertEqual(summary["report"]["planned"], "8")
        self.assertEqual(summary["report"]["acknowledged"], "8")
        self.assertEqual(summary["report"]["reordered"], "0")
        self.assertEqual(summary["report"]["duplicates"], "0")
        directory, = self.directory.iterdir()
        self.assertEqual(verify_attempt(directory)["acknowledged"], "8")

    def test_streaming_trace_summary_matches_a_real_attempt(self):
        summary, ticks = self.series("poll-v1", 2000, rate=2, seconds=2, warmup=0, drain=3, cooldown=0)
        directory, = self.directory.iterdir()
        for filename in ("polls.jsonl", "handler.jsonl"):
            with gzip.open(directory / (filename + ".gz"), "wb") as output:
                output.write((directory / filename).read_bytes())
        self.assertEqual(duration_trace(directory, "https", "cpp_to_java"),
                         (len(ticks), 1, int(summary["request_bytes"]), int(summary["response_bytes"]), 0))

    def test_endurance_starts_real_agents_and_can_be_cancelled(self):
        work = self.directory / "input"
        work.mkdir()
        contracts = ROOT / "contracts/benchmark/v1"
        shutil.copy(contracts / "schema.json", work)
        request = json.loads((contracts / "request.json").read_bytes())
        profile = json.loads((contracts / "profile.json").read_bytes())
        request.update(resource_profile="research", scenario={"id": "S10", "version": 1, "duration_profile": "24h"},
                       repetitions=1, timing={"warmup_s": 0, "measure_s": 86400, "drain_s": 1, "cooldown_s": 0})
        request["workload"]["rate_per_second"] = [1]
        profile["resource_profile"] = "research"
        profile["quotas"].update(deadline_s=87001, startup_s=120, max_messages=1000000, disk_mib=4096)
        for name, value in (("request.json", request), ("profile.json", profile)):
            (work / name).write_text(json.dumps(value))
        study_tool(shutil.which("java"), args.jar.resolve(), work, "prepare", long_run=True)
        manifest = json.loads((work / "manifest.json").read_bytes())
        attempt = PollAttempt(self.directory, args.cpp.resolve(), args.jar.resolve(), manifest=manifest)
        result = attempt.execute(lambda: attempt.phase == "measuring")
        self.assertEqual(attempt.lease, 87001)
        self.assertEqual((result["status"], result["clean"]), ("cancelled", True), result)
        self.assertEqual(set(result["processes"]), {"cpp", "java"})
        self.assertTrue((attempt.path / "resource-0.jsonl").is_file())
        self.assertFalse((attempt.path / "lease").exists())

    def test_commands_require_a_correlated_application_result(self):
        summary, ticks = self.series("controlled", 100, seconds=2, rate=4, warmup=1, drain=2,
                                     cooldown=0, direction="java_to_cpp")
        self.assertEqual(summary["commands"], 8)
        self.assertEqual(summary["report"]["acknowledged"], "8")
        self.assertEqual(summary["report"]["delivered"], "8")
        self.assertEqual(summary["report"]["duplicates"], "0")
        self.assertEqual(sum(t["events"] for t in ticks), 0)
        self.assertEqual(sum(t["results"] for t in ticks), 8)
        self.assertGreater(int(summary["wait_max_ns"]), 0)

    def test_recalculation_rejects_modified_downloads(self):
        self.series("controlled", 100, seconds=1, rate=3, warmup=1, drain=2, cooldown=0, direction="java_to_cpp")
        original, = list(self.directory.iterdir())
        self.assertEqual(verify_attempt(original)["acknowledged"], "3")
        for defect in ("hash", "missing", "correlation", "rtt", "profile"):
            with self.subTest(defect=defect):
                copy = shutil.copytree(original, self.directory / defect)
                if defect in ("hash", "missing", "correlation"):
                    index = copy / "java/index.json"
                    data = json.loads(index.read_bytes())
                    block = copy / "java" / data["blocks"][0]["name"]
                    rows = block.read_bytes().splitlines(keepends=True)
                    if defect == "missing":
                        rows.pop()
                    else:
                        rows[0] = rows[0].replace(b'"1-1"', b'"1-9"')
                    block.write_bytes(b"".join(rows))
                    if defect != "hash":
                        data["blocks"][0].update(rows=len(rows), bytes=block.stat().st_size,
                                                 sha256=hashlib.sha256(block.read_bytes()).hexdigest())
                        index.write_text(json.dumps(data))
                elif defect == "rtt":
                    for name in ("summary.json", "report.json"):
                        path = copy / name
                        data = json.loads(path.read_bytes())
                        data.get("report", data)["rtt"]["p50"] = "0"
                        path.write_text(json.dumps(data))
                else:
                    path = copy / "summary.json"
                    path.write_text(json.dumps(json.loads(path.read_bytes()) | {"profile": "poll-v1"}))
                with self.assertRaises(ValueError):
                    verify_attempt(copy)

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
