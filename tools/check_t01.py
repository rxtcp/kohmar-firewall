"""Cross-check a local T01 campaign against the actual client's PostgreSQL reference trace."""

import argparse
import hashlib
import json
from pathlib import Path


def check(condition, name):
    if not condition:
        raise ValueError(name)


def read(path):
    return json.loads(path.read_bytes())


def observations(directory):
    index = read(directory / "index.json")
    check(index["missing"] == "0", "incomplete_journal")
    for number, block in enumerate(index["blocks"]):
        check(block["name"] == f"block-{number}.jsonl", "block_number")
        data = (directory / block["name"]).read_bytes()
        check(hashlib.sha256(data).hexdigest() == block["sha256"] and len(data) == block["bytes"], "block_checksum")
        check(len(data.splitlines()) == block["rows"], "block_count")
        yield from map(json.loads, data.splitlines())


def inspect(directory):
    summary = read(directory / "summary.json")
    plan = read(directory / "plan.json")
    result = read(directory / "result.json")
    check(result["clean"] and result["status"] == "complete", "attempt")
    check(summary["kind"] == "agents-mtls" and summary["synthetic_handler"], "provenance")
    traces = [json.loads(row) for row in (directory / "polls.jsonl").read_bytes().splitlines()]
    frames = [json.loads(row) for row in (directory / "handler.jsonl").read_bytes().splitlines()]
    check(len(frames) == len(traces) == summary["http_requests"], "requests")
    check(traces and not traces[0]["reused"] and traces[0]["events"] == 0, "cold")
    check(int(traces[0]["tls_ns"]) > 0 and int(traces[0]["tcp_ns"]) > 0, "cold_timing")
    check(len(traces) > 1 and all(t["reused"] for t in traces[1:]), "keep_alive")
    for i, (sender, handler) in enumerate(zip(traces, frames)):
        check(sender["http"] == handler["http"] == "HTTP/1.1", "http")
        check(sender["snapshot"] == handler["snapshot"] == str(i + 1), "frame")
        check(all(sender[k] == handler[k] for k in ("request_bytes", "response_bytes")), "body")
        check(sender["acknowledged"] and 0 <= sender["events"] <= 64 and handler["commands"] <= 1, "bounds")
        if i:
            check(int(traces[i-1]["finished_ns"]) <= int(sender["sent_ns"]), "parallel_requests")
    expected = plan["manifest"]["runs"][plan["repeat"]]
    report = summary["report"]
    sides = {}
    for role in ("cpp", "java"):
        lines = list(observations(directory / role))
        for line in lines:
            check(line["attempt_id"] == expected["attempt_id"] and line["run_id"] == expected["run_id"], "scope")
        sides[role] = {r["correlation_id"]: r for r in lines if r["phase"] == "measure"}
    if plan["manifest"]["request"]["workload"]["direction"] == "java_to_cpp":
        sides = {"cpp": sides["java"], "java": sides["cpp"]}
    sent = {key for key, r in sides["cpp"].items() if "submitted_ns" in r}
    received = set(sides["java"])
    applied = {key for key, r in sides["cpp"].items() if "ack_received_ns" in r and r["ack_level"] == "handler"}
    check(applied <= received <= sent <= sides["cpp"].keys(), "id_balance")
    balance = [len(sides["cpp"]), len(sent), len(received), len(applied)]
    check(balance == [int(report[k]) for k in ("planned", "submitted", "delivered", "acknowledged")], "balances")
    check(report["planned"] == expected["count"] and summary["inputs_sha256"] == expected["inputs_sha256"], "inputs")
    check(report["unsent"] == summary["dropped"], "queue")
    return {"kind": summary["kind"], "profile": summary["profile"], "period_ms": summary["poll_ms"],
            "balance": balance, "dropped": summary["dropped"], "inputs": summary["inputs_sha256"],
            "http": len(frames), "sizes": [t["events"] for t in traces], "skipped": summary["skipped_ticks"],
            "commands": summary["commands"], "attempt_id": expected["attempt_id"]}


def compare(reference, runs):
    observed = read(reference)
    check(observed["kind"] == "device-v1-postgresql", "reference")
    main = observed["series"]["65"]
    unique = {key for frame in main for key in frame["ids"]}
    check(len(unique) == 65 and main[0]["ids"] == main[1]["ids"], "reference_replay")
    check(main[1]["arrival_ms"] - main[0]["arrival_ms"] >= 3500, "missed_tick")
    check(all(f["http"] == "HTTP/1.1" and len(f["commands"]) <= 1 for f in main), "reference_protocol")
    check(observed["series"]["512"][0]["dropped"] == "0" and
          observed["series"]["513"][0]["dropped"] == "1", "reference_capacity")
    results = [inspect(entry) for entry in sorted(runs.iterdir()) if entry.is_dir()]
    standard = [run for run in results if run["profile"] == "poll-v1"]
    example = read(Path(__file__).resolve().parents[1] / "contracts/benchmark/v1/manifest.json")
    check({r["inputs"] for r in standard} == {r["inputs_sha256"] for r in example["runs"]}, "repeats")
    check(all(r["period_ms"] == 2000 and r["balance"] == [100] * 4 for r in standard), "profile")
    controlled = [run for run in results if run["profile"] == "controlled" and run["balance"][0] == 20
                  and not run["commands"]]
    check({r["period_ms"] for r in controlled} == {100, 500, 2000} and
          len({r["inputs"] for r in controlled}) == 1, "controlled")
    check(any(int(r["dropped"]) and 64 in r["sizes"] for r in results), "overload")
    check(any(r["commands"] == 1 for r in results), "command")
    return {"reference": {"kind": observed["kind"], "unique": len(unique),
                          "raw": sum(len(frame["ids"]) for frame in main),
                          "batch_limit": max(len(frame["ids"]) for frame in main),
                          "statuses": observed["statuses"]}, "attempts": results}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path)
    parser.add_argument("runs", type=Path)
    args = parser.parse_args()
    print(json.dumps(compare(args.reference, args.runs), indent=2))
