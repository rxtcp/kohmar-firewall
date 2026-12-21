"""Recalculate results of isolated native calls from the saved Java journal."""

import argparse
from hashlib import sha256
import json
import re
from pathlib import Path

from check_interaction import distribution, verify
from check_transport import REFERENCE, checksum, digest, read, require

MODES = ("empty", "array", "buffer", "batch")
PROTOCOLS = {"T08": "jni", "T09": "ffm", "T11": "jna"}


def analyze(folder, plan, plan_hash):
    manifest = plan["manifest"]
    run = manifest["runs"][plan["repeat"]]
    load = manifest["request"]["workload"]
    size, = load["payload_bytes"]
    rate, = load["rate_per_second"]
    count = int(run["count"])
    index = read(folder / "java/index.json")
    require(index["complete"] and index["missing"] == "0" and index["completed"] == count, "incomplete journal")
    expected = []
    checksum_input = sha256()
    for sequence in range(count):
        message = REFERENCE["message"](int(load["seed"]), plan["repeat"], sequence, "bytes", size)
        expected.append(str(sum(bytes.fromhex(message["body"]["hex"]))))
        checksum_input.update(REFERENCE["encode"](message) + b"\n")
    require(checksum_input.hexdigest() == run["inputs_sha256"], "input hash")
    require(digest([str(i * 10**9 // rate) for i in range(count)]) == run["schedule_sha256"], "schedule hash")
    positions = dict.fromkeys(MODES, 0)
    measured = {mode: [] for mode in MODES}
    copy_bytes = dict.fromkeys(MODES, 0)
    elements = dict.fromkeys(MODES, 0)
    prep = {mode: [] for mode in MODES}
    cpu = {mode: [] for mode in MODES}
    order = []
    for number, block in enumerate(index["blocks"]):
        require(block["name"] == f"block-{number}.jsonl", "block order")
        raw = (folder / "java" / block["name"]).read_bytes()
        require(len(raw) == block["bytes"] and checksum(raw) == block["sha256"], "block integrity")
        lines = raw.splitlines()
        require(len(lines) == block["rows"], "row count")
        for row in map(json.loads, lines):
            mode = row["mode"]
            require(mode in MODES and row["ack"] == "local" and row["abi"] == plan["abi"]
                    and row["attempt_id"] == run["attempt_id"] and row["generation"] == plan["generation"],
                    "call provenance")
            position, length = row["index"], row["elements"]
            require(position == positions[mode] and length == (min(4, count - position) if mode == "batch" else 1)
                    and 0 <= position < position + length <= count, "call order")
            require(row["status"] == 0 and row["input_bytes"] == (0 if mode == "empty" else length * size)
                    and row["results"] == ([] if mode == "empty" else expected[position:position + length]),
                    "call outcome")
            require(row["copied_bytes"] == (size if mode == "array" else 0), "copy accounting")
            for key in ("duration_ns", "preparation_ns", "thread_cpu_ns"):
                require(key not in row or re.fullmatch(r"0|[1-9][0-9]*", row[key]), "duration")
            order.append((mode, position))
            positions[mode] += length
            copy_bytes[mode] += row["copied_bytes"]
            elements[mode] += length
            measured[mode].append(int(row["duration_ns"]))
            prep[mode].append(int(row["preparation_ns"]))
            if "thread_cpu_ns" in row:
                cpu[mode].append(int(row["thread_cpu_ns"]))
    require(all(value == count for value in positions.values()), "call balance")
    expected_order = []
    for position in range(count):
        expected_order.extend((mode, position) for mode in MODES[:3])
        if (position + 1) % 4 == 0 or position + 1 == count:
            expected_order.append(("batch", position - position % 4))
    require(order == expected_order, "operation order")
    report = dict(valid=True, ackLevel="local", planned=str(count), acknowledged=str(count), errors="0",
                  operations={mode: dict(transitions=len(measured[mode]), elements=elements[mode], copy_bytes=copy_bytes[mode],
                                         ns_per_element=sum(measured[mode]) / elements[mode],
                                         duration=distribution(measured[mode]), preparation=distribution(prep[mode]),
                                         thread_cpu=distribution(cpu[mode])) for mode in MODES}, resources=index["runtime"])
    require(plan_hash == checksum((folder / "plan.json").read_bytes()), "plan hash")
    return report


def verify_attempt(folder):
    plan = read(folder / "plan.json")
    result = read(folder / "result.json")
    summary = read(folder / "summary.json")
    manifest = plan["manifest"]
    run = manifest["runs"][plan["repeat"]]
    settings = manifest["plan"]["settings"]["transport"]
    require(plan["adapter"] in PROTOCOLS and
            plan["adapter"] == summary["adapter"] == manifest["request"]["variants"][0]["adapter"]
            and settings["ack"] == "local" and settings["native_abi"] == plan["abi"]
            and settings["protocol"] == PROTOCOLS[plan["adapter"]]
            and manifest["request"]["placement"] == "in_process" and manifest["request"]["workload"]["direction"] == "java_native"
            and summary["ack"] == "local" and plan["abi"] == 1, "native boundary")
    require(result["clean"] and result["status"] == "complete" and result["attempt_id"] == run["attempt_id"]
            and result["generation"] == plan["generation"] and result["processes"].keys() == {"java"}, "native isolation")
    require(digest(manifest["plan"]) == manifest["plan_sha256"] == summary["plan_sha256"]
            and run["inputs_sha256"] == summary["inputs_sha256"], "manifest")
    for name in ("before.json", "after.json"):
        proof = read(folder / name)
        require(proof["artifacts"]["native"] == plan["library_sha256"]
                and all(proof[key] == result[key] for key in ("attempt_id", "generation", "plan")), "native build")
        if plan["adapter"] == "T11":
            require(proof["artifacts"]["jna"] == proof["dependencies"]["jna-5.19.1.jar"] == plan["jna_sha256"]
                    and re.fullmatch(r"[a-f0-9]{64}", plan["jna_sha256"]), "JNA build")
    events = read(folder / "events.json")
    require([e["command"] for e in events if e["command"] != "status"] == ["link", "start", "drain", "report", "stop"],
            "control order")
    require(all(a["sequence"] < b["sequence"] and int(a["time_ns"]) <= int(b["time_ns"])
                for a, b in zip(events, events[1:])), "control sequence")
    report = analyze(folder, plan, result["plan"])
    verify(report, read(folder / "report.json"), "native report")
    verify(report, summary["report"], "native summary")
    return report


def differences(group, baseline, candidate):
    results = {}
    for mode in MODES:
        left, right = (group[adapter]["operations"][mode] for adapter in (baseline, candidate))
        require(all(left[factor] == right[factor] for factor in ("transitions", "elements", "copy_bytes")),
                "call comparison modes")
        results[mode] = dict(p50_ns=int(right["duration"]["p50"]) - int(left["duration"]["p50"]),
                             ns_per_element=right["ns_per_element"] - left["ns_per_element"])
    return results


def pairs(folders):
    groups = {}
    seen = set()
    for path in folders:
        report = verify_attempt(path)
        plan = read(path / "plan.json")
        manifest = plan["manifest"]
        run = manifest["runs"][plan["repeat"]]
        proof = read(path / "before.json")
        require(run["attempt_id"] not in seen, "duplicate attempt")
        seen.add(run["attempt_id"])
        conditions = {key: proof[key] for key in ("kernel", "architecture", "cpu", "affinity", "jvm")
                      if key in proof}
        conditions["jdk"] = proof["artifacts"]["jdk"]
        params = manifest["plan"]["parameters"].copy()
        params.pop("variants")
        settings = manifest["plan"]["settings"]["transport"].copy()
        settings.pop("protocol")
        key = digest([run["inputs_sha256"], run["schedule_sha256"], plan["repeat"], plan["library_sha256"],
                      params, settings, conditions])
        group = groups.setdefault(key, {})
        adapter = plan["adapter"]
        require(adapter not in group, "ambiguous pair")
        group[adapter] = dict(attempt=run["attempt_id"], repeat=plan["repeat"], ack=report["ackLevel"],
                              library=plan["library_sha256"], operations=report["operations"])
    matched = {"T08", "T09", "T11"} if any("T11" in group for group in groups.values()) else {"T08", "T09"}
    results = []
    for key, group in groups.items():
        require(group.keys() == matched, "unmatched conditions")
        result = dict(conditions=key, observations=group, differences=differences(group, "T08", "T09"))
        if "T11" in group:
            result["jna_minus_jni"] = differences(group, "T08", "T11")
            result["jna_minus_ffm"] = differences(group, "T09", "T11")
        results.append(result)
    require(len(results) == 2 and {r["observations"]["T08"]["repeat"] for r in results} == {0, 1}, "two repeats")
    return dict(pairs=len(results), results=results)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folders", type=Path, nargs="+")
    parser.add_argument("--pairs", action="store_true")
    args = parser.parse_args()
    if args.pairs:
        print(json.dumps(pairs(args.folders), sort_keys=True, indent=2))
    else:
        for path in args.folders:
            print(path.name, json.dumps(verify_attempt(path), sort_keys=True))
