"""Validate the live firewall evidence contract with inert, rootless fixtures."""

import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from firewall_live_evidence import (  # noqa: E402 - CTest invokes this file directly.
    ObservationError,
    compare,
    correlate,
    load_manifest,
    paired_interval,
    valid_report,
)
from firewall_live_stand import fixture_observations, guest_observations  # noqa: E402

EXAMPLE = Path(__file__).parent / "fixtures/firewall-live-stand/manifest.json"


class FirewallLiveStandTest(unittest.TestCase):
    def setUp(self):
        self.manifest = load_manifest(EXAMPLE)
        self.records, self.status, self.failure = fixture_observations(self.manifest)

    def report(self, records=None):
        return correlate(self.manifest, self.records if records is None else records)

    def test_rootless_fixture_confirms_only_proven_drops(self):
        report = self.report()
        self.assertEqual((self.status, self.failure), ("complete", None))
        self.assertEqual(report["totals"],
                         {"planned": 12, "sent": 12, "delivered": 6, "blocked": 4, "undetermined": 2})
        self.assertEqual(report["metrics"]["ordinary_block_rate"]["value"], 1 / 5)
        self.assertEqual(report["metrics"]["ordinary_coverage"]["value"], 5 / 6)
        self.assertAlmostEqual(report["metrics"]["delivery_rate"]["value"], 6 / 0.11)
        self.assertEqual(report["losses"]["span_ns"], "112000000")
        self.assertTrue(all(item["expected"] == item["outcome"] for item in report["messages"]))
        decision = next(item for item in report["messages"] if item["id"] == "m09")
        self.assertEqual(decision["outcome"], "blocked")
        self.assertEqual(decision["chain"]["rule_id"], -1)
        self.assertEqual(decision["chain"]["command_id"], "apply-10")
        self.assertEqual(decision["chain"]["apply_delay_ns"], "1000000")
        self.assertTrue(any(row["kind"] == "received" and row["source"] == "receiver" for row in self.records))

    def test_partial_drop_evidence_and_old_boot_fail_closed(self):
        missing = [event for event in self.records
                   if not (event["kind"] == "ingress" and event["message_id"] == "m09")]
        results = {item["id"]: item for item in self.report(missing)["messages"]}
        self.assertEqual(results["m09"]["outcome"], "undetermined")
        changed = copy.deepcopy(self.records)
        for event in changed:
            if event["kind"] == "rule_applied":
                event["boot_id"] = "previous"
        result = next(item for item in self.report(changed)["messages"] if item["id"] == "m09")
        self.assertIsNone(result["chain"]["apply_delay_ns"])

    def test_replay_is_idempotent_and_conflicting_receipt_becomes_unknown(self):
        report = self.report()
        self.assertEqual(self.report(list(reversed(self.records)) + self.records), report)
        dropped = next(event for event in self.records
                       if event["kind"] == "verdict" and event["message_id"] == "m09")
        receive = dict(dropped, kind="received", source="receiver", sequence=99, boot_id="receiver")
        del receive["rule_id"], receive["verdict"]
        result = next(item for item in self.report(self.records + [receive])["messages"] if item["id"] == "m09")
        self.assertEqual((result["outcome"], result["reason"]), ("undetermined", "conflicting_delivery"))

    def test_late_receipt_and_equal_timestamps_are_counted_by_identity(self):
        prior = next(event for event in self.records if event["kind"] == "received" and event["message_id"] == "m07")
        late = dict(prior, sequence=99, message_id="m05")
        summary = self.report(self.records + [late, late])
        self.assertEqual(summary["totals"]["delivered"], 7)
        self.assertEqual(summary["totals"]["undetermined"], 1)
        self.assertEqual(summary["ordinary"], {"blocked": 1, "known": 6, "planned": 6})

    def test_manifest_rejects_changed_trace_and_duplicate_ids(self):
        manifest = copy.deepcopy(self.manifest)
        manifest["trace"][1]["id"] = manifest["trace"][0]["id"]
        with self.assertRaisesRegex(ObservationError, "trace.id"):
            load_manifest(manifest)
        manifest = copy.deepcopy(self.manifest)
        manifest["trace"][0]["group"] = "other"
        with self.assertRaisesRegex(ObservationError, "trace_sha256"):
            load_manifest(manifest)

    def test_comparison_checks_controls_and_records_interval_eligibility(self):
        control = self.report()
        candidate = dict(control, run_id="other", mode="fixed")
        comparison = compare(control, candidate, "mode")
        self.assertTrue(comparison["compatible"])
        self.assertEqual(comparison["delta"]["ordinary_block_rate_pp"], 0)
        self.assertEqual(comparison["interval"]["reason"], "insufficient_pairs")
        self.assertFalse(compare(control, dict(candidate, pace_ms=999), "mode")["compatible"])
        reordered = dict(candidate, sent_order=list(reversed(candidate["sent_order"])))
        self.assertEqual(compare(control, reordered, "mode")["reason"], "different_observed_input")
        with self.assertRaisesRegex(ObservationError, "report.groups"):
            valid_report(dict(candidate, groups={"unrelated": candidate["ordinary"]}))
        groups = {str(i): (1, 2) for i in range(12)}
        improved = {str(i): (0, 2) for i in range(12)}
        self.assertEqual(paired_interval(groups, improved)["bounds_pp"], [-50.0, -50.0])

    def test_guest_receipt_contributes_only_independent_send_and_receive_records(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "response.json"
            transport = [event for event in self.records if event["source"] in ("sender", "receiver")]
            path.write_text(json.dumps({"observations": transport, "after": {"rules": [[-1, 4]]}}))
            summary = self.report(guest_observations(path))
            self.assertEqual(summary["totals"]["blocked"], 0)
            self.assertEqual(summary["totals"]["undetermined"], 6)
            path.write_text(json.dumps({"observations": self.records}))
            with self.assertRaisesRegex(ObservationError, "guest_receipt.observations"):
                guest_observations(path)

    def test_absent_or_reset_counters_and_unshared_latency_clock_are_visible(self):
        reset = copy.deepcopy(self.records)
        stats = [event for event in reset if event["kind"] == "statistics"]
        stats[0]["losses"]["ring_skips"] = 9
        for event in reset:
            if event["kind"] == "rule_applied":
                event["clock"] = "incomparable"
        summary = self.report(reset)
        self.assertEqual(summary["losses"]["reason"], "counter_reset_or_clock")
        self.assertIsNone(summary["metrics"]["rule_apply_delay"]["median_ns"])
        unsent = self.report([])
        self.assertEqual(unsent["metrics"]["ordinary_block_rate"], {"value": None, "reason": "no_known_ordinary"})
        self.assertEqual(unsent["losses"], {"value": None, "reason": "missing_counters"})
        incomplete = correlate(self.manifest, self.records, "partial", "receiver_timeout")
        self.assertIsNone(incomplete["metrics"]["delivery_rate"]["value"])

    def test_interrupt_reaps_the_started_receiver(self):
        start_receiver = subprocess.Popen
        children = []

        def interrupt_receiver(*args, **kwargs):
            child = start_receiver(*args, **kwargs)
            communicate = child.communicate

            def interrupt_first_communication(*args, **kwargs):
                child.communicate = communicate
                raise KeyboardInterrupt

            child.communicate = interrupt_first_communication
            children.append(child)
            return child

        with patch("firewall_live_stand.subprocess.Popen", side_effect=interrupt_receiver):
            records, status, reason = fixture_observations(self.manifest)
        self.assertEqual((status, reason), ("interrupted", "interrupted"))
        self.assertIsNotNone(children[0].poll())
        self.assertTrue(any(record["kind"] == "sent" for record in records))

    def test_preparation_failure_and_sender_failure_are_distinguished(self):
        with patch("firewall_live_stand.subprocess.Popen", side_effect=OSError("unavailable")):
            records, status, reason = fixture_observations(self.manifest)
        self.assertEqual((records, status, reason), ([], "failed", "preparation_failed"))
        records, status, reason = fixture_observations(self.manifest, "sender")
        self.assertEqual((status, reason), ("partial", "sender_failed"))
        self.assertEqual(self.report(records)["totals"]["sent"], 6)

    def test_cli_timeout_preserves_evidence_and_allows_a_fresh_attempt(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            source = directory / "manifest.json"
            for fault, status in [("timeout", "partial"), ("exit", "failed")]:
                source.write_text(json.dumps(dict(self.manifest, timeout_ms=25 if fault == "timeout" else 3000)))
                output = directory / fault
                result = subprocess.run([sys.executable, str(ROOT / "tools/firewall_live_stand.py"), "run-fixture",
                                         str(source), str(output), "--fault", fault], capture_output=True,
                                        check=False, timeout=10)
                self.assertEqual(result.returncode, 1, result.stderr.decode())
                report = json.loads((output / "firewall-live.json").read_text())
                self.assertEqual(report["status"], status)
                self.assertTrue((output / "firewall-observations.jsonl").exists())
                self.assertFalse(list(output.glob("*.tmp")))
            occupied = subprocess.run([sys.executable, str(ROOT / "tools/firewall_live_stand.py"), "run-fixture",
                                       str(source), str(output)], capture_output=True, check=False, timeout=10)
            self.assertEqual(occupied.returncode, 2)
            self.assertIn(str(output), occupied.stderr.decode())
            original = json.loads(EXAMPLE.read_text())
            original.update(run_id="retry", retry_of=self.manifest["run_id"])
            source.write_text(json.dumps(original))
            subprocess.run([sys.executable, str(ROOT / "tools/firewall_live_stand.py"), "run-fixture",
                            str(source), str(directory / "retry")], check=True, timeout=10)


if __name__ == "__main__":
    unittest.main()
