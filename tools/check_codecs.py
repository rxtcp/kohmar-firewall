"""Recompute materialized-v1 results from downloaded frames, indices and raw observations."""

import argparse
import hashlib
import json
import math
import struct
from pathlib import Path


CONTRACT = Path(__file__).resolve().parents[1] / "contracts/benchmark/v1"
FORMATS = {"K01": "json", "K02": "protobuf", "K03": "messagepack", "K04": "cbor", "K05": "flatbuffers",
           "K06": "capnp", "K07": "binary"}


def require(value, message):
    if not value:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(document):
    return json.dumps(document, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()


def token(data):
    return len(data) + data[0] + data[len(data) // 2] + data[-1]


UNSIGNED = {"sequence", "packets", "alert_id", "version"}


def binary_map(value, unsigned, field=""):
    if isinstance(value, dict):
        return {key: binary_map(value[key], unsigned, key) for key in sorted(value)}
    if isinstance(value, list):
        return [binary_map(child, unsigned) for child in value]
    if field in unsigned:
        return int(value)
    if field == "hex":
        return bytes.fromhex(value)
    return value


def messagepack_frame(source):
    try:
        import msgpack
    except ImportError as missing:
        raise ValueError("K03 verification requires Python msgpack==1.2.4") from missing
    return msgpack.packb(binary_map(source, UNSIGNED), use_bin_type=True)


def cbor_frame(source):
    try:
        import cbor2
    except ImportError as missing:
        raise ValueError("K04 verification requires Python cbor2==5.9.0") from missing
    return cbor2.dumps(binary_map(source, UNSIGNED | {"expected_version"}), canonical=True)


def binary_frame(source):
    specification = json.loads((CONTRACT / "codec/binary-v1.json").read_bytes())
    corpus = specification["corpora"].index(source["corpus"])
    prefix = struct.pack("<BBHQII", source["schema_version"], corpus, 0, int(source["sequence"]),
                         source["payload_bytes"], source["actual_bytes"])
    payload = bytearray(prefix + bytes.fromhex(source["content_sha256"]))
    for key in specification["header_strings"]:
        value = source[key].encode("utf-8")
        payload += struct.pack("<H", len(value)) + value
    body = source["body"]
    payload.append(len(body))
    written = 0
    for identifier, (name, kind) in enumerate(specification["fields"][1:], 1):
        if name not in body:
            continue
        value = body[name]
        if kind == "text":
            encoded = value.encode("utf-8")
        elif kind == "bytes":
            encoded = bytes.fromhex(value)
        elif kind == "u64":
            encoded = struct.pack("<Q", int(value))
        elif kind == "i32":
            encoded = struct.pack("<i", value)
        elif kind == "bool":
            encoded = bytes((value,))
        elif kind == "i32x8":
            encoded = struct.pack("<8i", *value)
        else:
            raise ValueError("unsupported binary type")
        payload += struct.pack("<BBI", identifier, specification["types"].index(kind), len(encoded)) + encoded
        written += 1
    require(written == len(body), "unknown binary field")
    return bytes.fromhex(specification["magic_hex"]) + struct.pack("<I", 8 + len(payload)) + payload


def verify_operation(operation, samples, role, codec, encoded, other, source, logical, actual):
    cold, *steady = [row for row in samples if row["operation"] == operation]
    require(cold["phase"] == "cold" and cold["objects"] == 1 and len(steady) == 9, "missing cold or warm sample")
    count = min(1024, max(8, 524288 // len(other)))
    expected = {"decode": ord(logical["content_sha256"][0]), "validate": len(other),
                "read_fields": int(logical["sequence"]) ^ (logical["payload_bytes"] << 32) ^ logical["actual_bytes"]}
    value = expected.get(operation, token(other if operation == "loop" else encoded))
    for row in [cold, *steady]:
        require(row["language"] == role and row["codec"] == codec, "wrong measurement group")
        require(row["encoded_bytes"] == len(encoded) and int(row["elapsed_ns"]) >= 0, "bytes or time")
        if row is not cold:
            require(row["phase"] == "warm" and row["objects"] == count, "batch size")
        checksum = 0
        for _ in range(row["objects"]):
            checksum = (31 * checksum + value) % (1 << 64)
        require(int(row["check"]) == checksum, "observation checksum")
    median = sorted(int(r["elapsed_ns"]) for r in steady)[4] / count
    allocated = [int(r["allocated_bytes"]) for r in steady if r["allocated_bytes"] is not None]
    require(len(allocated) in (0, 9) and all(n >= 0 for n in allocated), "allocation")
    fields = dict(ns_per_object=median, ratio_json=len(encoded) / len(source),
                  allocated_bytes=sorted(allocated)[4] / count if allocated else None,
                  objects_per_second=1e9 / median if median else None)
    for key, value in fields.items():
        require(actual[key] is None if value is None else math.isclose(value, actual[key], rel_tol=1e-12), key)
    require(actual["encoded_bytes"] == len(encoded) and cold["elapsed_ns"] == actual["cold_ns"], "wrong size or cold")
    return dict(operation=operation, language=role, cold_ns=cold["elapsed_ns"], encoded_bytes=len(encoded), **fields)


def verify_events(directory, events, result, repeat, report):
    order = ["cpp", "java"]
    measurements = order[::-1] if repeat % 2 else order
    expected = [(role, "encode") for role in order] + [(role, "measure") for role in measurements]
    require([(e["language"], e["action"]) for e in events] == expected, "process order")
    for event in events:
        role, action = event["language"], event["action"]
        require(event["process"] == result["processes"][role + "-" + action], "process identity")
        ready, end = int(event["ready_ns"]), int(event["duration_ns"])
        require(0 < ready <= end, "process duration")
        origin = "source.json"
        if action == "measure":
            require(event["ready_ns"] == report["process_ready_ns"][role], "process readiness")
            require(ready < int(event["measuring_ns"]) <= end, "measurement interval")
            origin = ("cpp" if role == "java" else "java") + "/frame.bin"
        # Earlier materialized-v1 journals identify the input through the reader index alone.
        if "input_file" in event or "input_sha256" in event:
            require(event["input_file"] == origin and event["input_sha256"] == digest((directory / origin).read_bytes()),
                    "local input")


def verify(directory):
    def read(name):
        return json.loads((directory / name).read_bytes())

    source = (directory / "source.json").read_bytes()
    item = json.loads(source)
    require(source == canonical(item), "noncanonical source")
    content = item.pop("content_sha256")
    require(digest(canonical(item)) == content, "content")
    plan = read("plan.json")
    manifest = plan["manifest"]
    request = manifest["request"]
    require(request["level"] == "codec" and request["stand_profile"] == "local-test"
            and request["placement"] == "same_host", "stand")
    require(manifest["plan"]["settings"] == json.loads((CONTRACT / "codec/profile.json").read_bytes()), "profile")
    require(0 <= plan["repeat"] < len(manifest["runs"]) == request["repetitions"], "repeat")
    run = manifest["runs"][plan["repeat"]]
    load = request["workload"]
    require(load["generator_version"] == 1 and load["corpus"] == item["corpus"]
            and load["payload_bytes"] == [item["payload_bytes"]], "workload")
    summary = read("summary.json")
    require(run["inputs_sha256"] == digest(source) == summary["inputs_sha256"], "input hash")
    require(source == canonical(run["source"]) and run["repeat_index"] == plan["repeat"], "input identity")
    require(summary["plan_sha256"] == manifest["plan_sha256"] == run["variant_id"], "summary plan")
    require(manifest["request"] == manifest["plan"]["parameters"], "request")
    require(manifest["plan_sha256"] == digest(canonical(manifest["plan"])), "plan")
    result = read("result.json")
    require(result["clean"] and result["status"] == "complete", "attempt status")
    require(result["plan"] == digest((directory / "plan.json").read_bytes()), "attempt plan")
    variant, = request["variants"]
    codec = variant["adapter"]
    require(variant["profile"] == "materialized-v1" and codec in FORMATS
            and variant["codec"] == FORMATS[codec], "format")
    require((directory / "schema.json").read_bytes() == (CONTRACT / "schema.json").read_bytes(), "logical schema")
    if codec == "K02":
        require((directory / "messages.proto").read_bytes() == (CONTRACT / "codec/messages.proto").read_bytes(),
                "protobuf schema")
    if codec == "K05":
        require((directory / "messages.fbs").read_bytes() == (CONTRACT / "codec/messages.fbs").read_bytes(),
                "flatbuffers schema")
    if codec == "K06":
        require((directory / "messages.capnp").read_bytes() == (CONTRACT / "codec/messages.capnp").read_bytes(),
                "capnp schema")
    if codec == "K07":
        require((directory / "binary-v1.json").read_bytes() == (CONTRACT / "codec/binary-v1.json").read_bytes(),
                "binary schema")
    reference = {"K03": messagepack_frame, "K04": cbor_frame, "K07": binary_frame}.get(codec)
    expected_wire = reference(run["source"]) if reference else None
    require(result["attempt_id"] == run["attempt_id"], "attempt identity")
    require(plan["adapter"] == codec == summary["adapter"] and summary["level"] == "codec", "adapter")
    report = read("report.json")
    require(report == summary["report"] and report["valid"] and report["codec"] == codec, "report")
    if "corpus" in report or "payload_bytes" in report:
        require(report.get("corpus") == item["corpus"] and report.get("payload_bytes") == item["payload_bytes"],
                "report input")
    groups = ("loop", "encode", "encode_reuse", "decode") + (("validate", "read_fields") if codec in ("K05", "K06") else ())
    require("rtt" not in report and len(report["operations"]) == 2 * len(groups), "level")
    verify_events(directory, read("events.json"), result, plan["repeat"], report)
    for side in ("before", "after"):
        environment = read(side + ".json")
        require(environment["network"] is None and environment["snapshot"] == side
                and all(environment[key] == result[key] for key in ("attempt_id", "generation", "plan")), "environment")
    operations = []
    for role, peer in (("cpp", "java"), ("java", "cpp")):
        frame = (directory / role / "frame.bin").read_bytes()
        other = (directory / peer / "frame.bin").read_bytes()
        require(0 < len(frame) <= 262144 and frame == other and (codec != "K01" or frame == source), "wire form")
        if expected_wire is not None:
            require(frame == expected_wire, "binary wire form")
        index = read(role + "/index.json")
        require(index["missing"] == "0" and index["decoded_from"] == peer, "direction")
        require(index["frame_sha256"] == digest(frame) and index["peer_sha256"] == digest(other)
                and index["source_sha256"] == digest(source), "frame")
        require(index["process_ready_ns"] == report["process_ready_ns"][role], "startup")
        block, = index["blocks"]
        require(block["name"] == "block-0.jsonl" and block["rows"] == 10 * len(groups), "block")
        raw = (directory / role / "block-0.jsonl").read_bytes()
        require(block["sha256"] == digest(raw) and block["bytes"] == len(raw), "raw block")
        samples = [json.loads(row) for row in raw.splitlines()]
        require(len(samples) == 10 * len(groups), "record count")
        for op in groups:
            actual, = [entry for entry in report["operations"] if entry["language"] == role and entry["operation"] == op]
            operations.append(verify_operation(op, samples, role, codec, frame, other, source, run["source"], actual))
    return dict(codec=codec, corpus=item["corpus"], payload_bytes=item["payload_bytes"], repeat=plan["repeat"],
                study_id=manifest["study_id"], run_id=run["run_id"], attempt_id=run["attempt_id"],
                seed=load["seed"], process_ready_ns=report["process_ready_ns"],
                plan_sha256=manifest["plan_sha256"], inputs_sha256=digest(source), operations=operations)


def conditions(directory):
    # Native binaries and their format-specific libraries necessarily differ.
    keys = ("revision", "source_sha256", "compiler", "flags", "qt", "java", "jvm", "gc", "os", "kernel",
            "cpu", "cores", "affinity", "memory", "numa", "cgroup", "virtualization", "coordinator")
    snapshots = []
    for side in ("before", "after"):
        passport = json.loads((directory / (side + ".json")).read_bytes())
        shared = {key: passport[key] for key in keys}
        shared["artifacts"] = {key: passport["artifacts"][key] for key in ("java", "jdk", "jvm")}
        shared["jars"] = {name: sha for name, sha in passport["dependencies"].items() if name.endswith(".jar")}
        snapshots.append(digest(canonical(shared)))
    require(snapshots[0] == snapshots[1], "stand changed during measurement")
    return snapshots[0]


def comparison_groups(directories):
    groups = {}
    for directory in directories:
        trial = verify(directory)
        key = (trial["study_id"], trial["corpus"], trial["payload_bytes"])
        group = groups.setdefault(key, {})
        pair = group.setdefault(trial["repeat"], {})
        require(trial["codec"] not in pair, "duplicate format")
        trial["conditions_sha256"] = conditions(directory)
        pair[trial["codec"]] = trial
    return groups


def compare_pairs(directories, candidate="K02"):
    comparisons = []
    for (study, corpus, size), repeats in comparison_groups(directories).items():
        stand = None
        for repeat, pair in sorted(repeats.items()):
            require(pair.keys() == {"K01", candidate}, "missing format")
            left, right = pair["K01"], pair[candidate]
            require(left["inputs_sha256"] == right["inputs_sha256"] and left["seed"] == right["seed"], "pair input")
            stand = stand or left["conditions_sha256"]
            require(stand == left["conditions_sha256"] == right["conditions_sha256"], "pair conditions")
            encoded = {(op["language"], op["operation"]): op for op in right["operations"]}
            for row in left["operations"]:
                peer = encoded[row["language"], row["operation"]]
                comparisons.append(dict(study_id=study, corpus=corpus, payload_bytes=size, repeat=repeat,
                                        independent_repeats=len(repeats), inputs_sha256=left["inputs_sha256"],
                                        conditions_sha256=stand, K01=row, **{candidate: peer}))
    return comparisons


def compare_all(directories):
    comparisons = []
    for (study, corpus, size), repeats in comparison_groups(directories).items():
        stand = None
        for repeat, formats in sorted(repeats.items()):
            require(formats.keys() == FORMATS.keys(), "missing format")
            control = formats["K01"]
            stand = stand or control["conditions_sha256"]
            for entry in formats.values():
                require(entry["inputs_sha256"] == control["inputs_sha256"] and entry["seed"] == control["seed"], "series input")
                require(entry["conditions_sha256"] == stand, "series conditions")
            comparisons.append(dict(study_id=study, corpus=corpus, payload_bytes=size, repeat=repeat,
                                    independent_repeats=len(repeats), inputs_sha256=control["inputs_sha256"],
                                    conditions_sha256=stand, formats={key: formats[key]["operations"] for key in FORMATS}))
    return comparisons


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--paired", action="store_true", help="match K01 and the candidate in one study by repeat and stand")
    modes.add_argument("--all", action="store_true", help="match K01–K07 in one study by repeat and stand")
    parser.add_argument("--candidate", choices=("K02", "K03", "K04", "K05", "K06", "K07"), default="K02")
    parser.add_argument("directories", type=Path, nargs="+")
    args = parser.parse_args()
    try:
        if args.paired:
            results = compare_pairs(args.directories, args.candidate)
        elif args.all:
            results = compare_all(args.directories)
        else:
            results = [verify(directory) for directory in args.directories]
        print(json.dumps(results, indent=2))
    except (OSError, KeyError, TypeError, IndexError, ValueError) as error:
        parser.error(str(error))
