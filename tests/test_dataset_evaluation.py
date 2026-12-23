"""Small reproducible captures for both dataset adapters and their command line."""

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from pcap_fixture import ASSETS, SECOND, START, ethernet, pcap, tcp, udp

EVAL = Path(sys.argv.pop(1)).resolve()
METRICS = Path(__file__).resolve().parents[1] / "tools" / "dataset_evaluation.py"


class DatasetEvaluation(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def capture(self, name, dataset, records, *, profile=ASSETS, **labels):
        input_file = self.root / f"{name}.pcap"
        pcap(input_file, [(stamp, ethernet(frame)) for stamp, frame in records])
        subprocess.run([EVAL, "score", "--pcap", input_file, "--capture", name, "--profile", profile,
                        "--output", self.root / name, "--packets"], check=True)
        return {"id": name, "dataset": dataset, "version": "fixture-v1", "group": name,
                "split": "test", "pcap": input_file.name, "run": name, "label_version": "fixture-v1",
                **labels}

    def report(self, captures, dataset, ok=True, *, details=False, selection=()):
        manifest = self.root / "experiment.json"
        manifest.write_text(json.dumps({"format_version": 1, "captures": captures}))
        command = [sys.executable, METRICS, manifest, "--dataset", dataset]
        command.extend(f"--capture={capture}" for capture in selection)
        detail_file = self.root / "details.jsonl"
        if details:
            command.extend(["--details", detail_file])
        result = subprocess.run(command,
                                capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode == 0, ok, result.stderr)
        report = json.loads(result.stdout) if ok else result.stderr
        if not details or not ok:
            return report
        header, *units = [json.loads(line) for line in detail_file.read_text().splitlines()]
        self.assertEqual(header, {"format_version": 1, "type": "header"})
        for name, metrics in report["detectors"].items():
            eligible = [row for row in units if row["detector"] == name and row["eligible"]]
            self.assertEqual(len(eligible), metrics["eligible"])
            self.assertEqual(sum(row["scored"] for row in eligible), metrics["scored"])
            for cell, count in metrics["confusion"].items():
                self.assertEqual(sum(row["cell"] == cell for row in eligible), count)
        return report, units

    def test_cic_scenarios_group_chunks_and_class_coverage(self):
        benign = self.capture("normal", "ciciot2023", [(START, udp()), (START + SECOND, udp())],
                              label="benign", label_source="fixture scenario")
        attack = self.capture("attack", "ciciot2023", [(START, tcp(2)), (START + SECOND, tcp(16))],
                               label="malicious", label_source="fixture scenario")
        unsupported = self.capture("unsupported", "ciciot2023", [(START + 3 * SECOND, bytes(20))],
                                    label="malicious", label_source="fixture scenario")
        unsupported["group"] = "attack"
        report, details = self.report([benign, attack, unsupported], "ciciot2023", details=True)
        self.assertEqual(report, self.report([benign, attack, unsupported], "ciciot2023"))
        attack_details = [row for row in details if row["detector"] == "som" and row["unit_id"] == "attack"]
        self.assertEqual(attack_details[0]["captures"], ["attack", "unsupported"])
        self.assertEqual(report["input"]["accepted"], 4)
        self.assertEqual(report["coverage_by_class"]["malicious"]["captures_without_ipv4"], 1)
        self.assertEqual(report["detectors"]["som"]["eligible"], 2)
        self.assertEqual(report["detectors"]["pst"]["eligible"], 1)
        self.assertEqual(report["detectors"]["som"]["benign_exposure_ns"], str(SECOND))
        self.assertEqual(report["detectors"]["som"]["latency"]["unconfirmed"], 1)
        comparison = report["comparison"]
        self.assertEqual(comparison["cohort"]["status"], "complete")
        self.assertEqual(comparison["units"]["pst"]["type"], "scenario")
        self.assertEqual(comparison["units"]["som"]["count"], 2)
        self.assertEqual(comparison, self.report([unsupported, benign, attack], "ciciot2023")["comparison"])
        original = self.root / benign["pcap"]
        original.rename(self.root / "renamed.pcap")
        renamed = dict(benign, pcap="renamed.pcap")
        self.assertEqual(comparison, self.report([renamed, attack, unsupported], "ciciot2023")["comparison"])
        regrouped = self.report([renamed, attack, dict(unsupported, group="other")], "ciciot2023")["comparison"]
        self.assertNotEqual(comparison["cohort"]["evaluated_sha256"], regrouped["cohort"]["evaluated_sha256"])

    def test_new_dataset_can_reuse_scenario_annotations(self):
        capture = self.capture("extra", "local-example", [(START, udp())], label_format="scenario",
                               label="benign", label_source="fixture scenario")
        report = self.report([capture], "local-example")
        self.assertEqual(report["detectors"]["som"]["eligible"], 1)

    def test_comparison_distinguishes_changed_pcap_and_threshold(self):
        traffic = [(START, udp()), (START + SECOND, udp())]
        profile = self.root / "candidate-profile"
        shutil.copytree(ASSETS, profile)
        settings = profile / "ads.settings"
        settings.write_text(settings.read_text().replace("flow_anomaly_limit=21", "flow_anomaly_limit=42"))
        base = self.capture("base", "ciciot2023", traffic, label="benign", label_source="fixture")
        candidate = self.capture("candidate", "ciciot2023", traffic, profile=profile,
                                 label="benign", label_source="fixture")
        different = self.capture("different", "ciciot2023",
                                 [traffic[0], (START + SECOND, udp(source_port=1234))],
                                 label="benign", label_source="fixture")
        reports = [self.report([dict(entry, group="common")], "ciciot2023")["comparison"]
                   for entry in (base, candidate, different)]
        control, alternative, changed = reports
        self.assertEqual(control["configuration"]["evaluator_sha256"], hashlib.sha256(EVAL.read_bytes()).hexdigest())
        self.assertEqual(control["configuration"]["evaluator_status"], "known")
        self.assertEqual(control["cohort"], alternative["cohort"])
        self.assertEqual(control["units"], alternative["units"])
        self.assertNotEqual(control["configuration"]["thresholds"], alternative["configuration"]["thresholds"])
        self.assertNotEqual(control["cohort"]["evaluated_sha256"], changed["cohort"]["evaluated_sha256"])
        base_path = self.root / base["run"] / "run.json"
        base_info = json.loads(base_path.read_text())
        base_path.write_text(json.dumps(dict(base_info, revision="123456789abc-dirty")))
        unverified = self.report([base], "ciciot2023")["comparison"]["configuration"]
        self.assertEqual(unverified["revision_status"], "unknown")
        self.assertIsNone(unverified["revision"])
        different_path = self.root / different["run"] / "run.json"
        different_info = json.loads(different_path.read_text())
        different_path.write_text(json.dumps(dict(different_info, revision="abcdef123456")))
        mixed = self.report([base, different], "ciciot2023")["comparison"]["configuration"]
        self.assertEqual(mixed["revision_status"], "mixed")
        self.assertIsNone(mixed["revision"])
        different_path.write_text(json.dumps(dict(different_info, evaluator_sha256="b" * 64)))
        different_executable = self.report([base, different], "ciciot2023")["comparison"]["configuration"]
        self.assertEqual(different_executable["evaluator_status"], "mixed")
        self.assertIsNone(different_executable["evaluator_sha256"])

    def test_iot23_reverse_reused_key_ambiguous_unmatched_and_mixed(self):
        traffic = [
            (START, tcp(2)), (START + 1000, tcp(18, reverse=True)),
            (START + 2 * SECOND, tcp(2, seq=20)), (START + 2 * SECOND + 1000, udp()),
            (START + 2 * SECOND + 1500, udp(source_port=1234)),
            (START + 4 * SECOND, tcp(2, seq=40)), (START + 4 * SECOND + 2000, udp()),
            (START + 6 * SECOND, udp()), (START + 6 * SECOND + 1000, udp(source_port=1234)),
        ]
        capture = self.capture("flows", "iot23", traffic, zeek="conn.log", label_source="fixture Zeek")
        def time_str(stamp):
            return f"{stamp // SECOND}.{stamp % SECOND:09d}"

        rows = [
            (START, "C1", "10.0.0.8", 80, "192.168.64.3", 51000, "tcp", "0.000002", "Benign"),
            (START + 2 * SECOND, "C2", "10.0.0.8", 80, "192.168.64.3", 51000, "tcp", "0", "Malicious"),
            (START + 2 * SECOND, "C3", "10.0.0.8", 53, "192.168.64.3", 51000, "udp", "0.000002", "Benign"),
            (START + 4 * SECOND, "C4", "10.0.0.8", 80, "192.168.64.3", 51000, "tcp", "0.001", "Malicious"),
            (START + 4 * SECOND, "C5", "10.0.0.8", 80, "192.168.64.3", 51000, "tcp", "0.001", "Benign"),
            (START + 4 * SECOND, "C6", "10.0.0.8", 53, "192.168.64.3", 51000, "udp", "-", "-"),
        ]
        (self.root / "conn.log").write_text(
            "#separator \\x09\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tduration\tlabel\n"
            + "".join("\t".join([time_str(stamp), *map(str, fields)]) + "\n" for stamp, *fields in rows))
        report, details = self.report([capture], "iot23", details=True)
        self.assertTrue(any(row.get("mixed") and row.get("incomplete") for row in details))
        self.assertTrue(any(row.get("reason") == "ambiguous" for row in details))
        self.assertEqual(report["matching"]["packets"],
                         {"ambiguous": 1, "incomplete": 2, "matched": 4, "unmatched": 2})
        self.assertEqual(report["matching"]["windows"], {"clean": 1, "incomplete": 3, "mixed": 1})
        self.assertEqual(report["detectors"]["pst"]["eligible"], 2)
        self.assertEqual(report["detectors"]["som"]["eligible"], 1)
        metadata = report["comparison"]
        self.assertEqual(metadata["units"]["pst"]["type"], "flow")
        self.assertEqual(metadata["units"]["som"]["type"], "window")
        self.assertEqual(metadata, self.report([capture], "iot23")["comparison"])
        log = self.root / "conn.log"
        log.write_text(log.read_text().replace("\tMalicious\n", "\tBenign\n", 1))
        revised = self.report([capture], "iot23")["comparison"]
        self.assertNotEqual(metadata["cohort"]["evaluated_sha256"], revised["cohort"]["evaluated_sha256"])
        self.assertEqual(metadata["units"]["pst"]["count"], revised["units"]["pst"]["count"])
        self.assertNotEqual(metadata["units"]["pst"]["sha256"], revised["units"]["pst"]["sha256"])

    def test_rejects_split_leakage_and_partial_results(self):
        capture = self.capture("normal", "ciciot2023", [(START, udp())],
                               label="benign", label_source="fixture scenario")
        self.assertIn("split", self.report([capture, dict(capture, id="copy", split="train")],
                                           "ciciot2023", ok=False))
        duplicate = self.root / "duplicate.pcap"
        duplicate.write_bytes((self.root / capture["pcap"]).read_bytes())
        self.assertIn("bytes cross", self.report([
            capture, dict(capture, id="copy", split="train", group="distinct", pcap=duplicate.name),
        ], "ciciot2023", ok=False, selection=("normal",)))
        run_path = self.root / "normal" / "run.json"
        run = json.loads(run_path.read_text())
        run_path.write_text(json.dumps(dict(run, status="failed")))
        self.assertIn("completed score run", self.report([capture], "ciciot2023", ok=False))
        ready = self.capture("ready", "ciciot2023", [(START, udp(source_port=1234))],
                             label="malicious", label_source="fixture scenario")
        selected = self.report([capture, ready], "ciciot2023", selection=("ready",))
        self.assertEqual([entry["id"] for entry in selected["captures"]], ["ready"])
        self.assertEqual(selected["comparison"]["cohort"]["status"], "partial")
        self.assertEqual(selected["comparison"]["cohort"]["planned"], 2)
        self.assertEqual(selected["comparison"]["cohort"]["evaluated"], 1)
        self.assertNotEqual(selected["comparison"]["cohort"]["planned_sha256"],
                            selected["comparison"]["cohort"]["evaluated_sha256"])

    def test_control_confusion_matrix(self):
        sys.path.insert(0, str(METRICS.parent))
        try:
            from dataset_evaluation import Metrics
            metrics = Metrics()
            for actual, predicted in [(True, True), (True, True), (True, None), (False, True), (False, False)]:
                metrics.observe(actual, predicted)
            report = metrics.report()
            self.assertEqual(report["confusion"], {"TP": 2, "FP": 1, "TN": 1, "FN": 1})
            self.assertAlmostEqual(report["precision"]["value"], 2 / 3)
            self.assertAlmostEqual(report["recall"]["value"], 2 / 3)
            self.assertAlmostEqual(report["f1"]["value"], 2 / 3)
            self.assertAlmostEqual(report["score_coverage"]["value"], 4 / 5)
            self.assertIsNone(Metrics().report()["precision"]["value"])
        finally:
            sys.path.pop(0)


if __name__ == "__main__":
    unittest.main()
