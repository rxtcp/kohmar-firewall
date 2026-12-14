"""Exercise the file evaluator through its public CLI."""

import json
import resource
import signal
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from pcap_fixture import ASSETS, SECOND, START, ethernet, pcap, tcp, udp

EVAL = Path(sys.argv.pop(1)).resolve()

def rows(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


class FileEvaluation(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.input = self.root / "fixture.pcap"

    def run_eval(self, name, *, mode="score", success=True, capture="fixture", profile=ASSETS):
        output = self.root / name
        command = [EVAL, mode, "--pcap", self.input, "--capture", capture,
                   "--profile", profile, "--output", output]
        if mode == "score":
            command.append("--packets")
        result = subprocess.run(command, capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode == 0, success, result.stderr)
        return output, result.stderr

    def test_timeout_equal_timestamps_eof_skips_and_reproducibility(self):
        pcap(self.input, [
            (START, ethernet(tcp(2))),
            (START, ethernet(tcp(18, ack=1, reverse=True))),
            (START + SECOND, ethernet(udp())),
            (START + 2 * SECOND, ethernet(bytes(40), 0x86DD)),
            (START + 2 * SECOND, ethernet(tcp(16, 1, 1))),
            (START + 2 * SECOND + 2, ethernet(udp(0x2000))),
            (START + 2 * SECOND + 3, ethernet(udp()[:-1])),
            (START + 2 * SECOND + 4, ethernet(b"\x00" * 20)),
        ])
        first, _ = self.run_eval("first")
        second, _ = self.run_eval("second")
        scores = rows(first / "scores.jsonl")
        packets = rows(first / "packets.jsonl")
        self.assertEqual([s["detector"] for s in scores], ["pst", "pst", "som", "pst", "som"])
        self.assertEqual([s["packet_index"] for s in scores if s["detector"] == "pst"], [1, 2, 5])
        self.assertEqual([s["session_id"] for s in scores if s["detector"] == "pst"], [1, 1, 1])
        self.assertEqual(packets[0]["timestamp_ns"], str(START))
        self.assertEqual(packets[1]["timestamp_ns"], str(START))
        timeout, eof = [s for s in scores if s["detector"] == "som"]
        self.assertEqual((timeout["reason"], timeout["packet_indices"]), ("timeout", [1, 2, 3]))
        self.assertEqual((eof["reason"], eof["packet_indices"]), ("eof", [5]))
        self.assertEqual(timeout["closed_ns"], str(START + 2 * SECOND))
        self.assertEqual(eof["closed_ns"], str(START + 2 * SECOND + 4))
        self.assertTrue(any(not s["alert"] for s in scores))
        report = json.loads((first / "run.json").read_text())
        self.assertEqual(report["status"], "complete")
        self.assertEqual(report["counts"]["skipped"],
                         {"non_ipv4": 1, "fragment": 1, "truncated": 1, "malformed": 1})
        self.assertEqual(report["counts"], json.loads((second / "run.json").read_text())["counts"])
        for filename in ("scores.jsonl", "packets.jsonl"):
            self.assertEqual((first / filename).read_bytes(), (second / filename).read_bytes())

    def test_more_than_live_queue_capacity_and_fresh_sessions(self):
        packets = [(START + i, ethernet(tcp(16, i))) for i in range(1100)]
        pcap(self.input, packets)
        first, _ = self.run_eval("many")
        scores = rows(first / "scores.jsonl")
        self.assertEqual(sum(s["detector"] == "pst" for s in scores), 1100)
        self.assertIn("packet_limit", {s.get("reason") for s in scores})
        pcap(self.input, packets[:1])
        second, _ = self.run_eval("one")
        self.assertEqual(scores[0], rows(second / "scores.jsonl")[0])

    def test_bench_matches_full_export_without_writing_jsonl(self):
        pcap(self.input, [(START + i * 1000, ethernet(tcp(16, i) if i % 4 == 0 else udp()))
                          for i in range(5000)])
        scored, _ = self.run_eval("score")
        measured, _ = self.run_eval("bench", mode="bench")
        scored_run = json.loads((scored / "run.json").read_text())
        measured_run = json.loads((measured / "run.json").read_text())
        self.assertEqual(measured_run["counts"], scored_run["counts"])
        self.assertEqual(measured_run["score_sha256"], scored_run["score_sha256"])
        self.assertEqual(measured_run["counts"]["losses"]["score_queue"], 0)
        self.assertEqual(measured_run["benchmark"]["records_denominator"], 5000)
        self.assertGreater(measured_run["benchmark"]["accepted_packets_per_second"], 0)
        self.assertFalse((measured / "scores.jsonl").exists())
        self.assertFalse((measured / "packets.jsonl").exists())

    def test_rejects_bad_file_backwards_and_output_failure(self):
        self.input.write_bytes(b"bad")
        bad, diagnostic = self.run_eval("bad", success=False)
        self.assertIn("fixture.pcap", diagnostic)
        self.assertEqual(json.loads((bad / "run.json").read_text())["status"], "failed")
        pcap(self.input, [(START, ethernet(udp())), (START - 1, ethernet(udp()))])
        backwards, diagnostic = self.run_eval("backwards", success=False)
        self.assertIn("record 2", diagnostic)
        self.assertEqual(json.loads((backwards / "run.json").read_text())["status"], "failed")
        self.input.write_bytes(self.input.read_bytes()[:-1])
        _, diagnostic = self.run_eval("short_record", success=False)
        self.assertIn("record 2", diagnostic)
        (self.root / "occupied").write_text("preserve")
        self.run_eval("occupied", success=False)
        self.assertEqual((self.root / "occupied").read_text(), "preserve")

    def test_missing_model_fails_before_emitting_scores(self):
        profile = self.root / "profile"
        profile.mkdir()
        for source in [ASSETS / "ads.settings", *ASSETS.glob("*.samples")]:
            if source.name != "flow.samples":
                shutil.copyfile(source, profile / source.name)
        pcap(self.input, [(START, ethernet(udp()))])
        output, diagnostic = self.run_eval("missing-model", success=False, profile=profile)
        self.assertIn("flow.samples", diagnostic)
        self.assertFalse((output / "scores.jsonl").exists())
        self.assertEqual(json.loads((output / "run.json").read_text())["status"], "failed")

    def test_partial_score_write_is_reported_as_failed(self):
        pcap(self.input, [(START + i, ethernet(tcp(16, i))) for i in range(500)])
        output = self.root / "limited"

        def limit_output():
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (4096, 4096))

        result = subprocess.run(
            [EVAL, "score", "--pcap", self.input, "--capture", "limited", "--profile", ASSETS,
             "--output", output],
            preexec_fn=limit_output, capture_output=True, text=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("scores.jsonl", result.stderr)
        self.assertEqual(json.loads((output / "run.json").read_text())["status"], "failed")

    def test_ethernet_vlan_cooked_and_empty_raw_microseconds(self):
        for link, frame in [
            (1, ethernet(struct.pack("!HH", 22, 0x0800) + udp(), 0x8100)),
            (113, bytes(14) + b"\x08\x00" + udp()),
            (276, b"\x08\x00" + bytes(18) + udp()),
            (101, udp()),
        ]:
            with self.subTest(link=link):
                pcap(self.input, [(START, frame)], link=link, endian=">", nanos=False)
                output, _ = self.run_eval(f"link-{link}")
                self.assertEqual(rows(output / "packets.jsonl")[0]["timestamp_ns"],
                                 str(START // 1000 * 1000))
        pcap(self.input, [], link=101)
        output, _ = self.run_eval("empty")
        self.assertEqual(rows(output / "scores.jsonl"), [])
        self.assertEqual(json.loads((output / "run.json").read_text())["counts"]["accepted"], 0)


if __name__ == "__main__":
    unittest.main()
