#!/usr/bin/env python3
"""Run inert Firewall fixtures and assemble reproducible reports from observations."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time

from dataset_evaluation import canonical, digest
from firewall_live_evidence import (
    MAX_BYTES, MAX_RECORDS, canonical_observations, check, compare, correlate,
    load_manifest, read_json, valid_report,
)


def event(source, kind, boot, sequence, time_ns, **fields):
    return dict(source=source, kind=kind, boot_id=boot, sequence=sequence,
                clock="fixture", at_ns=str(time_ns), **fields)


def receiver(fault):
    """Read only inert messages from the private pipe and record actual reads."""
    if fault == "exit":
        return 7
    if fault == "timeout":
        time.sleep(2)
    for sequence, line in enumerate(sys.stdin, 1):
        message = json.loads(line)
        print(json.dumps(event("receiver", "received", "receiver", sequence, message["at_ns"],
                               message_id=message["id"])), flush=True)
    return 0


def fixture_observations(manifest, fault="none"):
    check(manifest["environment"]["kind"] == "fixture", "fixture_environment_required")
    # Fixed fixture behavior is independent of the manifest's expected outcomes.
    boot = manifest["boot_id"]
    mode = manifest["mode"]
    records, delivery = [], []
    kernel_sequence = 0
    for index, item in enumerate(manifest["trace"]):
        if fault == "sender" and index == len(manifest["trace"]) // 2:
            break
        message = item["id"]
        stamp = index * max(2_000_000, manifest["pace_ms"] * 1_000_000)
        records.append(event("sender", "sent", "sender", index + 1, stamp, message_id=message))
        kernel_sequence += 1
        records.append(event("kernel", "ingress", boot, kernel_sequence, stamp + 1, message_id=message))
        slot = index % 12
        blocks = slot in {4, 8, 9, 10} if mode == "automatic" else mode == "fixed" and slot in {4, 8, 9}
        if blocks:
            kernel_sequence += 1
            if mode == "automatic" and slot >= 8:
                relation = {"alert_id": f"alert-{index + 1}", "message_id": message}
                records.append(event("device", "alert", boot, index * 3 + 1, stamp + 2, **relation))
                records.append(event("device", "rule_linked", boot, index * 3 + 2, stamp + 3,
                                     rule_id=-1, **relation))
                records.append(event("device", "rule_applied", boot, index * 3 + 3, stamp + 1_000_002,
                                     rule_id=-1, command_id=f"apply-{index + 1}", **relation))
            records.append(event("kernel", "verdict", boot, kernel_sequence, stamp + 1_000_003,
                                 message_id=message, rule_id=-1 if mode == "automatic" and slot >= 8 else 1,
                                 verdict="drop"))
        elif slot not in {5, 11}:
            delivery.append(canonical({"id": message, "at_ns": stamp + 500_000}) + b"\n")
    receiver_fault = fault if fault in {"timeout", "exit"} else "none"
    command = [sys.executable, str(Path(__file__).resolve()), "_receive-fixture", receiver_fault]
    status, failure = "complete", None
    try:
        child = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except OSError:
        return [], "failed", "preparation_failed"
    with child:
        try:
            output, _ = child.communicate(b"".join(delivery), timeout=manifest["timeout_ms"] / 1000)
            if child.returncode:
                status, failure = "failed", "receiver_failed"
            elif fault == "sender":
                status, failure = "partial", "sender_failed"
        except subprocess.TimeoutExpired:
            child.kill()
            output, _ = child.communicate()
            status, failure = "partial", "receiver_timeout"
        except KeyboardInterrupt:
            child.kill()
            output, _ = child.communicate()
            status, failure = "interrupted", "interrupted"
    lines = output.splitlines()
    records.extend(json.loads(line) for line in lines)
    if status == "complete":
        first = dict(kernel_losses=0, ring_skips=0, capture_queue_losses=0, score_queue_losses=0)
        last = dict(first, ring_skips=1)
        records.append(event("device", "statistics", boot, len(manifest["trace"]) * 3 + 1, 0, losses=first))
        records.append(event("device", "statistics", boot, len(manifest["trace"]) * 3 + 2,
                             stamp + 2_000_000, losses=last))
    return records, status, failure


def read_observations(path):
    with path.open("rb") as stream:
        data = stream.read(MAX_BYTES + 1)
    check(len(data) <= MAX_BYTES, "observation_file_size")
    lines = data.splitlines()
    check(len(lines) <= MAX_RECORDS, "observation_limit")
    return [json.loads(line) for line in lines if line.strip()]


def guest_observations(path):
    receipt = read_json(path)
    records = receipt.get("observations") if isinstance(receipt, dict) else None
    check(isinstance(records, list) and len(records) <= MAX_RECORDS and all(
        isinstance(record, dict) and record.get("source") in ("sender", "receiver") for record in records
    ), "guest_receipt.observations")
    return records


def matching_metrics(manifest, path):
    if path is None:
        return None
    check(path.stat().st_size <= MAX_BYTES, "dataset_metrics_file_size")
    with path.open("rb") as stream:
        data = stream.read(MAX_BYTES + 1)
    check(len(data) <= MAX_BYTES, "dataset_metrics_file_size")
    check(hashlib.sha256(data).hexdigest() == manifest.get("dataset_metrics_sha256"), "dataset_metrics_sha256")
    report = json.loads(data)
    detectors = report.get("detectors") if isinstance(report, dict) else None
    check(isinstance(detectors, dict) and {"pst", "som"} <= detectors.keys(), "dataset_detectors")
    return data


def publish(path, content):
    staging = path.with_suffix(path.suffix + ".tmp")
    try:
        staging.write_bytes(content)
        staging.replace(path)
    finally:
        staging.unlink(missing_ok=True)


def write_report(directory, manifest, records, status, failure, metrics):
    report = correlate(manifest, records, status, failure)
    raw = b"".join(canonical(row) + b"\n" for row in records)
    evidence = canonical_observations(manifest, records)
    check(len(raw) <= MAX_BYTES, "observation_file_size")
    report["artifacts"] = {
        "manifest": {"path": "firewall-manifest.json", "sha256": digest(manifest)},
        "observations": {"path": "firewall-observations.jsonl", "sha256": hashlib.sha256(evidence).hexdigest()},
        "input": {"path": "firewall-input.jsonl", "sha256": hashlib.sha256(raw).hexdigest()},
    }
    if metrics is not None:
        report["dataset_metrics"] = {"path": "metrics.json", "sha256": manifest["dataset_metrics_sha256"]}
    publish(directory / "firewall-manifest.json", canonical(manifest))
    publish(directory / "firewall-input.jsonl", raw)
    publish(directory / "firewall-observations.jsonl", evidence)
    if metrics is not None:
        publish(directory / "metrics.json", metrics)
    # Readers use the presence of the summary as the publication boundary.
    publish(directory / "firewall-live.json", canonical(report) + b"\n")


def main(arguments=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("validate").add_argument("manifest", type=Path)
    run = commands.add_parser("run-fixture")
    analyze = commands.add_parser("analyze")
    for command in (run, analyze):
        command.add_argument("manifest", type=Path)
        command.add_argument("output", type=Path)
        command.add_argument("--metrics", type=Path)
    run.add_argument("--fault", choices=["none", "timeout", "exit", "sender"], default="none")
    analyze.add_argument("observations", type=Path)
    analyze.add_argument("--guest-receipt", action="store_true",
                         help="read sender and receiver observations from a firewall study guest response")
    analyze.add_argument("--additional", type=Path, help="independent corroborating observations in JSONL")
    analyze.add_argument("--status", choices=["complete", "partial", "failed", "interrupted"], default="complete")
    analyze.add_argument("--reason")
    comparison = commands.add_parser("compare")
    comparison.add_argument("control", type=Path)
    comparison.add_argument("candidate", type=Path)
    comparison.add_argument("output", type=Path)
    comparison.add_argument("--factor", required=True)
    process = commands.add_parser("_receive-fixture", help=argparse.SUPPRESS)
    process.add_argument("fault")
    args = parser.parse_args(arguments)
    try:
        if args.command == "_receive-fixture":
            return receiver(args.fault)
        if args.command == "compare":
            left, right = (valid_report(read_json(path)) for path in (args.control, args.candidate))
            result = compare(left, right, args.factor)
            with args.output.open("xb") as stream:
                stream.write(canonical(result) + b"\n")
            return int(not result["compatible"])

        manifest = load_manifest(args.manifest)
        if args.command == "validate":
            print(manifest["trace_sha256"])
            return 0

        metrics = matching_metrics(manifest, args.metrics)
        if args.command == "analyze":
            reader = guest_observations if args.guest_receipt else read_observations
            records = reader(args.observations)
            if args.additional:
                records.extend(read_observations(args.additional))
            status, failure = args.status, args.reason
            # Fail before claiming the output directory for an invalid import.
            correlate(manifest, records, status, failure)
        else:
            check(manifest["environment"]["kind"] == "fixture", "fixture_environment_required")
        args.output.mkdir()
        if args.command == "run-fixture":
            records, status, failure = fixture_observations(manifest, args.fault)
        write_report(args.output, manifest, records, status, failure, metrics)
        return int(status != "complete")
    except (ValueError, OSError, OverflowError) as error:
        print(f"Firewall live stand: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
