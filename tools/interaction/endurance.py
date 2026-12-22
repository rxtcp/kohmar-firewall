"""Bounded resource journal and disk projection for the S10 duration profiles."""

import hashlib
import json
import os
from pathlib import Path
import shutil

from .executor import store
from .passport import ROOT
from .peer import Failure

RESERVE = 64 << 20
PILOT_LIMIT = 4 << 20
RESEARCH_LIMIT = 384 << 20
MAX_BLOCK = 2 << 20
INDEX = "resource-index.json"


def profiles():
    catalog = json.loads((ROOT / "contracts/benchmark/v1/scenarios.json").read_bytes())
    return next(scenario["duration_profiles"] for scenario in catalog["scenarios"] if scenario["id"] == "S10")


def document(path):
    return json.loads(path.read_bytes())


def check_block(root, name):
    path = root / name
    if path.is_symlink() or path.stat().st_size > MAX_BLOCK:
        raise Failure("resource_block")
    data = path.read_bytes()
    rows = [json.loads(line) for line in data.splitlines()]
    if not rows or len(data) > MAX_BLOCK or not data.endswith(b"\n"):
        raise Failure("resource_block")
    return {"name": name, "bytes": len(data), "rows": len(rows), "sha256": hashlib.sha256(data).hexdigest()}, rows


def records(root):
    index = document(root / INDEX)
    if index["schema_version"] != 1 or len(index["blocks"]) > 1024:
        raise Failure("resource_index")
    sequence, previous = 0, -1
    for number, block in enumerate(index["blocks"]):
        checked, rows = check_block(root, f"resource-{number}.jsonl")
        if checked != block:
            raise Failure("resource_block")
        for row in rows:
            if row["sequence"] != sequence or row["elapsed_ns"] <= previous:
                raise Failure("resource_order")
            sequence += 1
            previous = row["elapsed_ns"]
            yield row
    if sequence != index["rows"]:
        raise Failure("resource_index")


class ResourceJournal:
    def __init__(self, path, block_rows, budget=PILOT_LIMIT):
        self.path = Path(path)
        self.block_rows = block_rows
        self.budget = budget
        self.pending = []
        self.index = {"schema_version": 1, "rows": 0, "blocks": []}
        self.last = -1
        if not (self.path / INDEX).exists():
            store(self.path, INDEX, self.index)
            return
        for row in records(self.path):
            self.last = row["elapsed_ns"]
        self.index = document(self.path / INDEX)
        orphan = self.path / f"resource-{len(self.index['blocks'])}.jsonl"
        (self.path / (orphan.name + ".part")).unlink(missing_ok=True)
        (self.path / (INDEX + ".part")).unlink(missing_ok=True)
        if orphan.is_file():
            block, rows = check_block(self.path, orphan.name)
            for offset, row in enumerate(rows):
                if row["sequence"] != self.index["rows"] + offset or row["elapsed_ns"] <= self.last:
                    raise Failure("resource_order")
                self.last = row["elapsed_ns"]
            self.commit(block)

    def append(self, sample):
        if sample["elapsed_ns"] <= self.last:
            raise Failure("resource_order")
        self.last = sample["elapsed_ns"]
        self.pending.append(sample | {"sequence": self.index["rows"] + len(self.pending)})
        if len(self.pending) >= self.block_rows:
            self.flush()

    def commit(self, block):
        self.index["rows"] += block["rows"]
        self.index["blocks"].append(block)
        store(self.path, INDEX, self.index)
        directory = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)

    def flush(self):
        if not self.pending:
            return
        data = b"".join(json.dumps(row, separators=(",", ":"), sort_keys=True).encode() + b"\n" for row in self.pending)
        if (len(data) > MAX_BLOCK or sum(block["bytes"] for block in self.index["blocks"]) + len(data) > self.budget
                or len(self.index["blocks"]) >= 1024 or shutil.disk_usage(self.path).free < RESERVE + len(data)):
            raise Failure("disk_limit")
        name = f"resource-{len(self.index['blocks'])}.jsonl"
        target = self.path / name
        staging = target.with_suffix(".jsonl.part")
        with staging.open("xb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        staging.replace(target)
        self.commit({"name": name, "bytes": len(data), "rows": len(self.pending),
                     "sha256": hashlib.sha256(data).hexdigest()})
        self.pending.clear()


def projection(duration, rate, pilot, budget):
    if duration not in ("24h", "72h") or not 1 <= rate <= 10000:
        raise ValueError("duration or rate")
    summary = document(pilot / "summary.json")
    if summary.get("endurance", {}).get("profile") != "pilot" or not summary["report"]["valid"]:
        raise Failure("pilot_required")
    seconds = profiles()[duration]["seconds"]
    samples = profiles()[duration]["sample_ms"]
    count = int(summary["report"]["planned"])
    if count <= 0 or any(int(summary["report"][key]) != count for key in ("submitted", "delivered", "acknowledged")):
        raise Failure("pilot_incomplete")
    measurements = {}
    for role in ("cpp", "java"):
        index = document(pilot / role / "index.json")
        paths = [pilot / role / block["name"] for block in index["blocks"]]
        measurements[role] = sum(path.stat().st_size for path in paths) + (pilot / role / "index.json").stat().st_size
    profile_rows = list(records(pilot))
    journal_bytes = sum(block["bytes"] for block in document(pilot / INDEX)["blocks"])
    events = seconds * rate
    observation_bytes = (sum(measurements.values()) * events + count - 1) // count
    resource_bytes = (journal_bytes * seconds * 1000 + len(profile_rows) * samples - 1) // (len(profile_rows) * samples)
    trace_bytes = sum((pilot / name).stat().st_size for name in ("polls.jsonl", "handler.jsonl", "events.json"))
    trace_bytes = (trace_bytes * events + count - 1) // count
    working = (observation_bytes + resource_bytes + trace_bytes) * 5 // 4
    required = 2 * working + RESERVE
    return {"profile": duration, "seconds": seconds, "offered_rate": rate, "events": events, "pilot_events": count,
            "pilot_observation_bytes": measurements, "working_bytes": working, "export_bytes": working,
            "reserve_bytes": RESERVE, "required_bytes": required, "budget_bytes": budget, "fits": budget >= required}


def metrics(path, profile="pilot"):
    peak = {"queue": 0, "disk": 0}
    nodes = {}
    gaps = []
    previous = None
    lost = None
    for row in records(path):
        peak["queue"] = max(peak["queue"], row["queue"])
        peak["disk"] = max(peak["disk"], row["disk_bytes"])
        for role, sample in row["participants"].items():
            stats = nodes.setdefault(role, {"rss_peak_bytes": 0, "descriptor_peak": 0})
            stats["rss_peak_bytes"] = max(stats["rss_peak_bytes"], sample["rss"])
            stats["descriptor_peak"] = max(stats["descriptor_peak"], sample["descriptors"])
        if previous is None:
            first = row
        elif any(row[key] < previous[key] for key in ("confirmed", "dropped", "gc_count", "gc_ns", "collector_cpu_ns")):
            raise Failure("resource_counter")
        if not row["link_up"] and lost is None:
            lost = row["elapsed_ns"]
        elif row["link_up"] and lost is not None:
            gaps.append({"start_ns": lost, "end_ns": row["elapsed_ns"]})
            lost = None
        previous = row
    if lost is not None:
        gaps.append({"start_ns": lost, "end_ns": None})
    if previous is None or previous["sequence"] == 0:
        raise Failure("resource_samples")
    index = document(path / INDEX)
    wall = previous["elapsed_ns"] - first["elapsed_ns"]
    return {"profile": profile, "samples": index["rows"], "blocks": len(index["blocks"]), "peak": peak,
            "collector_cpu_ns": previous["collector_cpu_ns"] - first["collector_cpu_ns"], "sample_window_ns": wall,
            "gc_count": previous["gc_count"] - first["gc_count"], "gc_ns": previous["gc_ns"] - first["gc_ns"],
            "acknowledged_per_second": (previous["confirmed"] - first["confirmed"]) * 10**9 / wall,
            "link_gaps": gaps, "nodes": nodes}
