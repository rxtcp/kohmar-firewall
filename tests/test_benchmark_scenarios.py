"""Exercise the scenario catalog through the compiled transport agents."""

import argparse
from collections import Counter
import ctypes
import json
import os
from pathlib import Path
import select
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from check_transport import verify_attempt  # noqa: E402
from interaction.endurance import ResourceJournal, projection, records  # noqa: E402
from interaction.executor import identifier, store  # noqa: E402
from interaction.peer import Failure, process_identity  # noqa: E402
from interaction.t01 import PollAttempt, read, rows  # noqa: E402


def scenario_attempt(work, cpp, jar, *, profile="controlled", **options):
    if options.get("adapter") == "T22":
        profile = args.nats_profile
    return PollAttempt(work, cpp, jar, profile=profile, **options)


def network_cases(adapters):
    cases = [(adapter, "network_delay", False) for adapter in adapters if adapter not in ("T06", "T07", "T12", "T13")]
    cases.extend(("T01", "network_" + profile, False) for profile in ("jitter", "loss", "rate", "outage"))
    cases.append(("T01", "network_outage", True))
    for adapter in sorted(set(adapters).intersection(("T14", "T15", "T16", "T17", "T18", "T19", "T20", "T21", "T22"))):
        cases.extend((adapter, "network_outage", cancel) for cancel in (False, True))
    return cases


def network_case_name(adapter, fault, cancel):
    return f"{adapter}-{fault}{'-cancel' if cancel else ''}.json"


def network_attempt(work, adapter, fault, manifest=None):
    return scenario_attempt(work, args.cpp, args.jar, profile="controlled", period=100,
                       adapter=adapter, scenario="S08", scenario_fault=fault, rate=8,
                       seconds=7, warmup=6, drain=10, cooldown=0, resource_profile="validation", manifest=manifest,
                       startup_s=80 if adapter == "T21" else None)


def save_attempt(attempt):
    shutil.copytree(attempt.path, args.evidence / attempt.attempt_id, ignore=shutil.ignore_patterns("work", "lease"))

class Scenarios(unittest.TestCase):
    def test_endurance_pilot_rotates_verifies_and_recovers_within_budget(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work)
            attempt = scenario_attempt(path, args.cpp, args.jar, profile="controlled", period=100, adapter=args.adapters[0],
                                  scenario="S10", rate=64, seconds=10, warmup=1, drain=5, cooldown=0)
            outcome = attempt.execute()
            if args.evidence:
                save_attempt(attempt)
            self.assertEqual((outcome["status"], outcome["clean"]), ("complete", True), outcome)
            report = verify_attempt(attempt.path)
            self.assertEqual((report["planned"], report["acknowledged"]), ("640", "640"))
            summary = read(attempt.path, "summary.json")["endurance"]
            self.assertGreater(summary["blocks"], 2)
            self.assertGreater(summary["nodes"]["java"]["descriptor_peak"], 0)
            self.assertGreater(summary["collector_cpu_ns"], 0)
            for role in ("cpp", "java"):
                self.assertGreater(len(read(attempt.path / role, "index.json")["blocks"]), 1)
            self.assertEqual(projection("24h", 10000, attempt.path, 10**9)["events"], 864000000)
            self.assertFalse(projection("72h", 10000, attempt.path, 10**9)["fits"])
            self.assertTrue(projection("24h", 1, attempt.path, 10**9)["fits"])

            recovery = path / "recover"
            recovery.mkdir()
            writer = ResourceJournal(recovery, block_rows=2)
            writer.append({"elapsed_ns": 1})
            writer.append({"elapsed_ns": 2})
            before = (recovery / "resource-index.json").read_bytes()
            writer.append({"elapsed_ns": 3})
            writer.append({"elapsed_ns": 4})
            # Simulate interruption between putting a complete block in place and replacing its index.
            (recovery / "resource-index.json").write_bytes(before)
            (recovery / "resource-index.json.part").write_bytes(b"{")
            resumed = ResourceJournal(recovery, block_rows=2, budget=150)
            resumed.append({"elapsed_ns": 5})
            with self.assertRaisesRegex(Failure, "disk_limit"):
                resumed.append({"elapsed_ns": 6})
            self.assertEqual([row["elapsed_ns"] for row in records(recovery)], [1, 2, 3, 4])
            if args.evidence:
                shutil.copytree(recovery, args.evidence / (attempt.attempt_id + "-recovery"))

    def test_scale_proves_separate_logical_devices_and_real_connection_group(self):
        profiles = [(adapter, 10, "total", 10, 2) for adapter in args.adapters]
        profiles.extend(("T01", devices, "total", 100, 11) for devices in (1, 10, 100, 1000))
        profiles.extend(("T01", devices, "per_device", 1, 2) for devices in (10, 100))
        with tempfile.TemporaryDirectory() as work:
            for adapter, devices, basis, rate, seconds in profiles:
                with self.subTest(adapter=adapter, devices=devices, basis=basis, rate=rate):
                    controls = {"connection": "two"} if adapter == "T01" and devices == 10 else None
                    attempt = scenario_attempt(Path(work), args.cpp, args.jar, profile="controlled", period=100,
                                          adapter=adapter, scenario="S09", rate=rate, seconds=seconds, warmup=1,
                                          drain=6, cooldown=0, device_count=devices, rate_basis=basis, controls=controls,
                                          resource_profile="validation" if devices > 10 else "smoke")
                    outcome = attempt.execute()
                    if args.evidence:
                        save_attempt(attempt)
                    self.assertEqual((outcome["status"], outcome["clean"]), ("complete", True), outcome)
                    report = verify_attempt(attempt.path)
                    offered = devices * rate if basis == "per_device" else rate
                    self.assertEqual((report["planned"], report["acknowledged"], report["duplicates"]),
                                     (str(offered * seconds), str(offered * seconds), "0"))
                    summary = read(attempt.path, "summary.json")["scale"]
                    self.assertEqual((summary["logical_sources"], summary["observed_sources"], summary["offered_rate"]),
                                     (devices, devices, offered))
                    self.assertGreater(summary["generator"]["rss_peak_bytes"], 0)
                    if controls:
                        self.assertEqual(summary["endpoints"], 2)
                    if adapter == "T18":
                        self.assertEqual(summary["routing_ids"], ["client-cpp"])

    def test_isolated_network_profiles_measure_effect_recovery_and_cancellation(self):
        profiles = network_cases(args.adapters)
        if args.network_case:
            requested = {name + ".json" for name in args.network_case}
            profiles = [case for case in profiles if network_case_name(*case) in requested]
            self.assertEqual(len(profiles), len(requested), args.network_case)
        with tempfile.TemporaryDirectory() as work:
            for adapter, fault, cancel in profiles:
                with self.subTest(adapter=adapter, fault=fault, cancel=cancel):
                    name = network_case_name(adapter, fault, cancel)
                    manifest = read(args.network_manifests, name) if args.network_manifests else None
                    attempt = network_attempt(Path(work), adapter, fault, manifest)
                    outcome = attempt.execute(cancelled=lambda cancel=cancel, attempt=attempt: cancel and attempt.network.active)
                    if args.evidence:
                        save_attempt(attempt)
                    self.assertEqual((outcome["status"], outcome["clean"]),
                                     ("cancelled" if cancel else "complete", True), outcome)
                    observed = read(attempt.path, "network.json")
                    self.assertEqual(observed["before"], observed["restored"]["state"])
                    self.assertTrue(observed["clean"])
                    if not cancel:
                        report = verify_attempt(attempt.path)
                        self.assertEqual(report["acknowledged"], "56")
                        summary = read(attempt.path, "summary.json")["network"]
                        self.assertGreater(summary["recovery_ns"], 0)
                        if fault == "network_outage":
                            self.assertEqual(summary["handler_confirmations_during"], 0)

    def test_participant_faults_prove_confirmation_boundary_cleanup_and_restart(self):
        profiles = [(adapter, "stop_java_after") for adapter in args.adapters]
        profiles.extend(("T01", fault) for fault in ("stop_java_before", "stop_cpp_before", "stop_cpp_after"))
        brokers = ("T10", "T20", "T21", "T22")
        for broker in brokers:
            if broker in args.adapters:
                profiles.extend((broker, fault) for fault in ("stop_broker_before", "stop_broker_after"))
        with tempfile.TemporaryDirectory() as work:
            for adapter, fault in profiles:
                with self.subTest(adapter=adapter, fault=fault):
                    attempt = scenario_attempt(Path(work), args.cpp, args.jar, profile="controlled", period=100,
                                          adapter=adapter, scenario="S07", scenario_fault=fault, rate=8,
                                          seconds=2, warmup=2, drain=5, cooldown=0)
                    outcome = attempt.execute()
                    if args.evidence:
                        save_attempt(attempt)
                    self.assertEqual((outcome["status"], outcome["clean"]), ("interrupted", True), outcome)
                    proof = read(attempt.path, "fault.json")
                    self.assertEqual(proof["confirmed"] == 0, fault.endswith("before"))
                    self.assertNotEqual(proof["deviation_ns"], 0)
                    for pid in outcome["processes"].values():
                        self.assertIsNone(process_identity(pid))
                    self.assertFalse(attempt.work.exists() or attempt.quarantined())
                    if (fault == "stop_java_after" and (adapter in ("T01", "T12", "T13", "T14", "T15", "T16", "T17", "T18", "T19", "T20", "T21", "T22"))
                            or fault == "stop_broker_after" and adapter in brokers):
                        self._check_restart(attempt, proof)

    def _check_restart(self, original, proof):
        manifest = original.plan["manifest"]
        replacement = manifest | {"runs": [manifest["runs"][0] | {"attempt_id": identifier()}, *manifest["runs"][1:]]}
        attempt = scenario_attempt(original.path.parent, args.cpp, args.jar, manifest=replacement,
                              generation=original.generation + 1, attempt_number=2)
        outcome = attempt.execute()
        if args.evidence:
            save_attempt(attempt)
        self.assertEqual((outcome["status"], outcome["clean"]), ("complete", True), outcome)
        report = verify_attempt(attempt.path)
        self.assertEqual((report["acknowledged"], report["duplicates"]), (report["planned"], "0"))
        self.assertEqual(replacement["runs"][0]["inputs_sha256"], manifest["runs"][0]["inputs_sha256"])
        marks = read(attempt.path, "events.json")
        elapsed = int(marks[0]["time_ns"]) - proof["stand_monotonic_ns"]
        self.assertGreater(elapsed, 0)
        store(attempt.path, "test-recovery.json", {"interruption": original.attempt_id, "retry": attempt.attempt_id,
                                                 "recovery_ns": elapsed, "duplicates": 0})
        if args.evidence:
            shutil.copyfile(attempt.path / "test-recovery.json", args.evidence / attempt.attempt_id / "test-recovery.json")

    def test_coordinator_crash_requires_lease_proof_before_retry(self):
        with tempfile.TemporaryDirectory() as work:
            attempt = scenario_attempt(Path(work), args.cpp, args.jar, profile="controlled", period=100, adapter=args.adapters[0],
                                  scenario="S07", scenario_fault="stop_coordinator_after", rate=8,
                                  seconds=2, warmup=2, drain=5, cooldown=0)
            job = {"attempt": attempt.attempt_id, "generation": attempt.generation, "ordinal": 0,
                   "manifest": attempt.plan["manifest"], "attempt_number": 1}
            runner = Path(__file__).resolve().parents[1] / "tools/interaction_job.py"
            command = [sys.executable, "-B", str(runner), str(args.cpp.resolve().parent), work]
            with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL) as coordinator:
                try:
                    coordinator.stdin.write(json.dumps(job).encode() + b"\n")
                    coordinator.stdin.flush()
                    self.assertEqual(coordinator.wait(timeout=25), 79)
                finally:
                    if coordinator.poll() is None:
                        coordinator.terminate()
            self.assertTrue(attempt.quarantined())
            self.assertFalse((attempt.path / "result.json").exists())
            participant_set = read(attempt.path, "lease")
            for identity in participant_set["members"].values():
                self.assertFalse(Path(f"/proc/{identity['pid']}").exists())
            before_recovery = time.monotonic_ns()
            completed = subprocess.run([*command, "recover"], input=json.dumps(job).encode() + b"\n", timeout=12)
            self.assertEqual(completed.returncode, 0, participant_set)
            outcome = read(attempt.path, "result.json")
            self.assertEqual((outcome["status"], outcome["clean"]), ("interrupted", True))
            self.assertFalse(attempt.work.exists() or attempt.quarantined())
            proof = read(attempt.path, "fault.json")
            self.assertGreater(proof["confirmed"], 0)
            store(attempt.path, "test-lease.json", participant_set | {"verified_after_ns": time.monotonic_ns() - before_recovery})
            if args.evidence:
                save_attempt(attempt)
            self._check_restart(attempt, proof)

    def test_unplanned_coordinator_exit_reclaims_local_lease(self):
        self.assertEqual(ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0), 0)
        with tempfile.TemporaryDirectory() as work:
            attempt = scenario_attempt(Path(work), args.cpp, args.jar, profile="controlled", period=100,
                                       adapter="T01", rate=8, seconds=8, warmup=2, drain=4, cooldown=0)
            job = {"attempt": attempt.attempt_id, "generation": attempt.generation, "ordinal": 0,
                   "manifest": attempt.plan["manifest"], "attempt_number": 1}
            runner = Path(__file__).resolve().parents[1] / "tools/interaction_job.py"
            command = [sys.executable, "-B", str(runner), str(args.cpp.resolve().parent), work]
            payload = json.dumps(job).encode() + b"\n"
            with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0) as worker:
                try:
                    worker.stdin.write(payload)
                    deadline = time.monotonic() + 25
                    while True:
                        delay = deadline - time.monotonic()
                        self.assertTrue(delay > 0 and select.select([worker.stdout], [], [], delay)[0])
                        line = worker.stdout.readline()
                        self.assertTrue(line, "coordinator exited before measuring")
                        if line == b"measuring\n":
                            break
                    lease = read(attempt.path, "lease")
                    self.assertEqual(lease["owner"], process_identity(worker.pid))
                    self.assertEqual(set(lease["members"]), {"cpp", "java"})
                    live = subprocess.run([*command, "recover"], input=payload, timeout=12, capture_output=True)
                    self.assertEqual(live.returncode, 1)
                    self.assertTrue(attempt.quarantined())
                    stopped = time.monotonic_ns()
                finally:
                    if worker.poll() is None:
                        worker.kill()
                    worker.wait(timeout=10)

            for identity in lease["members"].values():
                deadline = time.monotonic() + 10
                while not os.waitpid(identity["pid"], os.WNOHANG)[0]:
                    self.assertLess(time.monotonic(), deadline)
                    time.sleep(0.05)
                self.assertIsNone(process_identity(identity["pid"]))
            with (subprocess.Popen([*command, "recover"], stdin=subprocess.PIPE) as first,
                  subprocess.Popen([*command, "recover"], stdin=subprocess.PIPE) as second):
                for contender in (first, second):
                    contender.stdin.write(payload)
                    contender.stdin.close()
                self.assertEqual(sorted(contender.wait(timeout=12) for contender in (first, second)), [0, 1])
            outcome = read(attempt.path, "result.json")
            self.assertEqual((outcome["status"], outcome["clean"]), ("interrupted", True))
            self.assertEqual(outcome["recovery"]["members"], lease["members"])
            self.assertFalse(attempt.quarantined() or attempt.work.exists())
            if args.evidence:
                save_attempt(attempt)
            self._check_restart(attempt, {"stand_monotonic_ns": stopped})

    def test_mixed_workload_serves_both_streams_and_confirms_one_urgent_command(self):
        with tempfile.TemporaryDirectory() as work:
            for adapter in args.adapters:
                with self.subTest(adapter=adapter):
                    attempt = scenario_attempt(Path(work), args.cpp, args.jar, profile="controlled", period=500,
                                          adapter=adapter, scenario="S06", rate=10, seconds=2, warmup=1, drain=5, cooldown=0)
                    outcome = attempt.execute()
                    if args.evidence:
                        save_attempt(attempt)
                    self.assertEqual((outcome["status"], outcome["clean"]), ("complete", True), outcome)
                    report = verify_attempt(attempt.path)
                    self.assertEqual((report["planned"], report["acknowledged"]), ("20", "20"))
                    summary = read(attempt.path, "summary.json")
                    self.assertEqual(summary["commands"], 1)
                    self.assertEqual(summary["mixed"]["streams"], {
                        "snapshot": {"planned": 5, "delivered": 5, "missing": 0},
                        "alert": {"planned": 15, "delivered": 15, "missing": 0},
                    })
                    self.assertEqual(summary["mixed"]["fairness"], 1.0)
                    self.assertGreater(summary["mixed"]["urgent"]["result_ns"], 0)

    def test_rules_and_model_queries_return_the_verified_state(self):
        with tempfile.TemporaryDirectory() as work:
            for adapter in args.adapters:
                with self.subTest(adapter=adapter):
                    attempt = scenario_attempt(Path(work), args.cpp, args.jar, profile="controlled", period=100,
                                          adapter=adapter, scenario="S05", rate=8, seconds=1, warmup=1, drain=5, cooldown=0)
                    outcome = attempt.execute()
                    if args.evidence:
                        save_attempt(attempt)
                    self.assertEqual((outcome["status"], outcome["clean"]), ("complete", True), outcome)
                    report = verify_attempt(attempt.path)
                    self.assertEqual((report["planned"], report["acknowledged"], report["errors"]), ("8", "8", "1"))
                    results = [row["policy_result"] for row in rows(attempt.path / "handler.jsonl") if "policy_result" in row]
                    self.assertEqual([row["state_version"] for row in results], ["1", "2", "3", "4", "4", "5", "5", "5"])
                    self.assertEqual(results[4]["status"], "rejected")
                    self.assertEqual(results[4]["rules"], results[3]["rules"])
                    self.assertEqual([rule["rule_id"] for rule in results[3]["rules"]], [2, 1])
                    self.assertEqual(results[-1]["rules"], [{"rule_id": 2, "priority": 50, "enabled": True}])
                    self.assertEqual(len(results[-2]["cells"]), 4)
                    self.assertEqual(results[-1]["cells"], results[-2]["cells"][1:2])

    def test_scheduled_commands_preserve_ids_and_distinguish_retries_rejections_and_timeouts(self):
        profiles = [(adapter, "none") for adapter in args.adapters] + [
            ("T01", fault) for fault in ("command_retry", "command_reject", "command_timeout")]
        with tempfile.TemporaryDirectory() as work:
            for adapter, fault in profiles:
                with self.subTest(adapter=adapter, fault=fault):
                    rate = 2 if fault == "none" else 1
                    attempt = scenario_attempt(Path(work), args.cpp, args.jar, profile="controlled", period=100,
                                          adapter=adapter, scenario="S04", scenario_fault=fault, rate=rate,
                                          seconds=1, warmup=1, drain=3, cooldown=0)
                    outcome = attempt.execute()
                    if args.evidence:
                        save_attempt(attempt)
                    self.assertEqual((outcome["status"], outcome["clean"]), ("complete", True), outcome)
                    report = verify_attempt(attempt.path)
                    self.assertEqual(report["planned"], str(rate))
                    self.assertEqual(report["acknowledged"], "0" if fault == "command_timeout" else str(rate))
                    summary = read(attempt.path, "summary.json")
                    self.assertEqual(summary["commands"], 0 if fault in ("command_reject", "command_timeout") else rate)
                    self.assertEqual(report["duplicates"], "1" if fault == "command_retry" else "0")
                    self.assertEqual(report["errors"], "1" if fault in ("command_reject", "command_timeout") else "0")
                    folder = attempt.path / "java"
                    scheduled = [int(row["scheduled_ns"]) for block in read(folder, "index.json")["blocks"]
                                 for row in rows(folder / block["name"])]
                    self.assertGreater(min(scheduled), 0)

    def test_alert_burst_records_the_planned_phases_and_queue_recovery(self):
        profiles = [(adapter, 10) for adapter in args.adapters] + [("T01", rate) for rate in (100, 1000, 10000)]
        with tempfile.TemporaryDirectory() as work:
            for adapter, rate in profiles:
                with self.subTest(adapter=adapter, rate=rate):
                    attempt = scenario_attempt(Path(work), args.cpp, args.jar, profile="controlled", period=500,
                                          adapter=adapter, scenario="S03", rate=rate, seconds=1, warmup=1, drain=12, cooldown=0,
                                          resource_profile="validation" if rate > 100 else "smoke")
                    outcome = attempt.execute()
                    if args.evidence:
                        save_attempt(attempt)
                    self.assertEqual((outcome["status"], outcome["clean"]), ("complete", True), outcome)
                    report = verify_attempt(attempt.path)
                    self.assertEqual(report["planned"], str(rate))
                    self.assertEqual(report["acknowledged"], report["submitted"])
                    metrics = read(attempt.path, "summary.json")["burst"]
                    self.assertEqual([phase["name"] for phase in metrics["phases"]], ["baseline", "burst", "recovery"])
                    self.assertEqual(sum(phase["planned"] for phase in metrics["phases"]), rate)
                    self.assertEqual(metrics["final_queue_depth"], 0)
                    if rate >= 1000:
                        self.assertGreater(int(report["unsent"]), 0)

    def test_normal_telemetry_delivers_current_snapshots_and_rare_alerts_in_order(self):
        with tempfile.TemporaryDirectory() as work:
            for adapter in args.adapters:
                with self.subTest(adapter=adapter):
                    attempt = scenario_attempt(Path(work), args.cpp, args.jar, profile="controlled", period=500,
                                          adapter=adapter, scenario="S02", rate=10, seconds=2, warmup=1, drain=6, cooldown=0)
                    outcome = attempt.execute()
                    if args.evidence:
                        save_attempt(attempt)
                    self.assertEqual((outcome["status"], outcome["clean"]), ("complete", True), outcome)
                    report = verify_attempt(attempt.path)
                    self.assertEqual([report[key] for key in ("planned", "delivered", "acknowledged")], ["20"] * 3)
                    folder = attempt.path / "java"
                    records = [row for block in read(folder, "index.json")["blocks"] for row in rows(folder / block["name"])]
                    self.assertEqual(Counter(row["operation"] for row in records), {"alert": 1, "snapshot": 19})
                    self.assertEqual([int(row["sequence"]) for row in records], list(range(1, 21)))
                    self.assertFalse(any(row["duplicate"] or row["out_of_order"] for row in records))

    def test_idle_records_background_exchanges_without_creating_logical_events(self):
        with tempfile.TemporaryDirectory() as work:
            for adapter in args.adapters:
                with self.subTest(adapter=adapter):
                    attempt = scenario_attempt(Path(work), args.cpp, args.jar, profile="controlled", period=500,
                                          adapter=adapter, scenario="S01", seconds=3, warmup=1, drain=0, cooldown=0)
                    outcome = attempt.execute()
                    if args.evidence:
                        save_attempt(attempt)
                    self.assertEqual((outcome["status"], outcome["clean"]), ("complete", True), outcome)
                    report = verify_attempt(attempt.path)
                    self.assertEqual([report[key] for key in ("planned", "submitted", "delivered", "acknowledged")], ["0"] * 4)
                    self.assertEqual(report["lossReason"], "no_submissions")
                    self.assertIsNone(report["lossPercent"])
                    self.assertIsNone(report["errorPercent"])
                    metrics = read(attempt.path, "summary.json")["idle"]
                    self.assertEqual(set(metrics["nodes"]), {"cpp", "java"})
                    self.assertGreater(metrics["sample_ns"], 10**9)
                    if adapter in ("T01", "T02"):
                        self.assertGreater(metrics["background_exchanges"], 1)
                        self.assertGreater(metrics["request_bytes"], 0)
                        self.assertGreater(metrics["response_bytes"], 0)
                    for node in metrics["nodes"].values():
                        self.assertGreater(node["rss_peak_bytes"], 0)
                        self.assertGreaterEqual(node["cpu_ns"], 0)
                        self.assertGreaterEqual(node["voluntary_switches"], 0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--cpp", required=True, type=Path)
    parser.add_argument("--jar", required=True, type=Path)
    parser.add_argument("--adapters", default=["T01"], nargs="+")
    parser.add_argument("--evidence", type=Path, default=os.environ.get("KOHMAR_SCENARIO_EVIDENCE"))
    parser.add_argument("--nats-profile", choices=("nats-core", "nats-jetstream"), default="nats-core")
    parser.add_argument("--network-manifests", type=Path)
    parser.add_argument("--network-case", action="append")
    parser.add_argument("--prepare-network", type=Path)
    args, cases = parser.parse_known_args()
    if args.prepare_network:
        args.prepare_network.mkdir(parents=True, exist_ok=True)
        for adapter, fault, cancel in network_cases(args.adapters):
            manifest = network_attempt(args.prepare_network, adapter, fault).plan["manifest"]
            store(args.prepare_network, network_case_name(adapter, fault, cancel), manifest)
        sys.exit(0)
    unittest.main(argv=[__file__, *cases], verbosity=2)
