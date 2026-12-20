"""Recalculate results of isolated native calls from the saved Java journal."""

import argparse
from hashlib import sha256
import json
import re
from pathlib import Path

from check_interaction import distribution, verify
from check_transport import REFERENCE, checksum, digest, read, require

MODES = ("empty", "array", "buffer", "batch")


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
            positions[mode] += length
            copy_bytes[mode] += row["copied_bytes"]
            elements[mode] += length
            measured[mode].append(int(row["duration_ns"]))
            prep[mode].append(int(row["preparation_ns"]))
            if "thread_cpu_ns" in row:
                cpu[mode].append(int(row["thread_cpu_ns"]))
    require(all(value == count for value in positions.values()), "call balance")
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
    require(plan["adapter"] == summary["adapter"] == manifest["request"]["variants"][0]["adapter"]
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
    events = read(folder / "events.json")
    require([e["command"] for e in events if e["command"] != "status"] == ["link", "start", "drain", "report", "stop"],
            "control order")
    require(all(a["sequence"] < b["sequence"] and int(a["time_ns"]) <= int(b["time_ns"])
                for a, b in zip(events, events[1:])), "control sequence")
    report = analyze(folder, plan, result["plan"])
    verify(report, read(folder / "report.json"), "native report")
    verify(report, summary["report"], "native summary")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folders", type=Path, nargs="+")
    for path in parser.parse_args().folders:
        print(path.name, json.dumps(verify_attempt(path), sort_keys=True))
