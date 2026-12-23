#!/usr/bin/env python3
"""Evaluate completed ads_eval score runs against local dataset annotations."""

from __future__ import annotations

import argparse
from contextlib import ExitStack
import hashlib
import heapq
import ipaddress
import json
import math
import re
import statistics
import tempfile
from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from decimal import Decimal
from pathlib import Path

NS = 10**9
DETECTORS = ("pst", "som")
DATASET_FORMATS = {"ciciot2023": "scenario", "iot23": "zeek"}
LABELS = {"benign": False, "malicious": True}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


class EligibleUnits:
    def __init__(self):
        self.parts = {detector: [] for detector in DETECTORS}

    def scope(self, key):
        # Keep one stream per detector and group or capture so manifest order is immaterial.
        streams = {detector: hashlib.sha256() for detector in DETECTORS}
        for detector, stream in streams.items():
            self.parts[detector].append((key, stream))

        def append(detector, *identity):
            streams[detector].update(canonical(identity) + b"\n")

        return append

    def report(self, unit_rules, metrics):
        return {
            detector: {"type": unit, "eligibility": rule, "count": metrics[detector].eligible,
                       "sha256": digest(sorted((key, stream.hexdigest()) for key, stream in self.parts[detector]))}
            for detector, (unit, rule) in unit_rules.items()
        }


def ratio(numerator, denominator, reason):
    return {"value": numerator / denominator if denominator else None,
            "reason": None if denominator else reason}


@dataclass
class Metrics:
    confusion: Counter = field(default_factory=Counter)
    eligible: int = 0
    scored: int = 0
    unknown: int = 0
    inapplicable: int = 0
    benign_exposure: int = 0
    benign_alerts: int = 0
    eof_alerts: int = 0
    episodes: int = 0
    unconfirmed: int = 0
    eof_only: int = 0
    delays: list = field(default_factory=list)

    def observe(self, actual, predicted, details=None, unit=None):
        self.eligible += 1
        self.scored += predicted is not None
        cell = ("T" if actual == bool(predicted) else "F") + ("P" if predicted else "N")
        self.confusion[cell] += 1
        if details is not None:
            details(dict(unit, eligible=True, actual=actual, predicted=bool(predicted), cell=cell,
                         scored=predicted is not None, reason="no_score" if predicted is None else None))

    def episode(self, start, first_alarm, eof_alarm=False):
        if start is None:
            self.unconfirmed += 1
            return
        self.episodes += 1
        if first_alarm is not None:
            self.delays.append(max(0, first_alarm - start))
        else:
            self.eof_only += eof_alarm

    def merge(self, other):
        self.confusion.update(other.confusion)
        self.delays.extend(other.delays)
        for name in ("eligible", "scored", "unknown", "inapplicable", "benign_exposure",
                     "benign_alerts", "eof_alerts", "episodes", "unconfirmed", "eof_only"):
            setattr(self, name, getattr(self, name) + getattr(other, name))

    def report(self):
        tp, fp, tn, fn = (self.confusion[name] for name in ("TP", "FP", "TN", "FN"))
        return {
            "confusion": {"TP": tp, "FP": fp, "TN": tn, "FN": fn},
            "eligible": self.eligible,
            "scored": self.scored,
            "unknown": self.unknown,
            "inapplicable": self.inapplicable,
            "eligible_without_score": self.eligible - self.scored,
            "score_coverage": ratio(self.scored, self.eligible, "no eligible labeled observations"),
            "precision": ratio(tp, tp + fp, "no predicted positives"),
            "recall": ratio(tp, tp + fn, "no labeled positives"),
            "f1": ratio(2 * tp, 2 * tp + fp + fn, "no labeled or predicted positives"),
            "benign_exposure_ns": str(self.benign_exposure),
            "benign_alerts": self.benign_alerts,
            "false_alerts_per_hour": ratio(self.benign_alerts * 3600 * NS, self.benign_exposure,
                                           "no nonzero wholly benign capture duration"),
            "eof_alerts": self.eof_alerts,
            "latency": {
                "confirmed": self.episodes, "measured": len(self.delays),
                "missed": self.episodes - len(self.delays) - self.eof_only,
                "eof_only": self.eof_only, "unconfirmed": self.unconfirmed,
                "median_ns": (str(statistics.median_low(self.delays)) if self.delays else None),
                "reason": None if self.delays else "no matched non-EOF alarm after a confirmed start",
            },
        }


def rows(path):
    with path.open(encoding="utf-8") as stream:
        for index, line in enumerate(stream, 1):
            try:
                yield json.loads(line)
            except ValueError as error:
                raise ValueError(f"{path}:{index}: {error}") from error


def fingerprint(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_experiment(path):
    description = json.loads(path.read_text(encoding="utf-8"))
    if description["format_version"] != 1:
        raise ValueError("unsupported experiment format")
    captures = description["captures"]
    ids, partitions = set(), {}
    seen_paths = {}
    for entry in captures:
        for key_name in ("id", "dataset", "version", "group", "split", "pcap", "run",
                      "label_source", "label_version"):
            if not isinstance(entry[key_name], str) or not entry[key_name]:
                raise ValueError(f"capture {entry.get('id')}: expected nonempty {key_name}")
        capture_id = entry["id"]
        if "benign_capture" in entry and not isinstance(entry["benign_capture"], bool):
            raise ValueError(f"{capture_id}: benign_capture must be a boolean")
        dataset, split = entry["dataset"], entry["split"]
        label_format = entry.get("label_format", DATASET_FORMATS.get(dataset))
        if capture_id in ids or split not in ("train", "validation", "test"):
            raise ValueError(f"{capture_id}: duplicate id or invalid split")
        if not isinstance(label_format, str) or label_format not in ANNOTATION_ADAPTERS:
            raise ValueError(f"{capture_id}: expected label_format {' or '.join(ANNOTATION_ADAPTERS)}")
        entry["label_format"] = label_format
        ids.add(capture_id)
        keys = [("group", dataset, entry["group"]), ("pcap path", (path.parent / entry["pcap"]).resolve())]
        for name in ("device", "source_capture", "dependency_group"):
            if name in entry:
                if not isinstance(entry[name], str) or not entry[name]:
                    raise ValueError(f"{capture_id}: expected nonempty {name}")
                keys.append((name, entry[name]))
        for key in keys:
            if partitions.setdefault(key, split) != split:
                raise ValueError(f"{capture_id}: {key[0]} crosses an experiment split")
        pcap_path = keys[1][1]
        if pcap_path not in seen_paths:
            seen_paths[pcap_path] = fingerprint(pcap_path)
        entry["pcap_sha256"] = seen_paths[pcap_path]
        if partitions.setdefault(("pcap hash", entry["pcap_sha256"]), split) != split:
            raise ValueError(f"{capture_id}: PCAP bytes cross an experiment split")
    return captures


@dataclass
class Run:
    entry: dict
    directory: Path
    info: dict

    @classmethod
    def load(cls, root, entry):
        directory = root / entry["run"]
        info = json.loads((directory / "run.json").read_text(encoding="utf-8"))
        if info["status"] != "complete" or info["mode"] != "score" or info["format_version"] != 1:
            raise ValueError(f"{directory}: expected a completed score run with format version 1")
        if info["capture_id"] != entry["id"] or info["inputs"]["pcap"]["sha256"] != entry["pcap_sha256"]:
            raise ValueError(f"{directory}: capture identifier or PCAP hash differs from experiment")
        return cls(entry, directory, info)

    @property
    def duration(self):
        return int(self.info["last_ns"]) - int(self.info["first_ns"]) if self.info["first_ns"] else 0

    def scores(self):
        counts = Counter()
        for row in rows(self.directory / "scores.jsonl"):
            detector = row["detector"]
            if (row["capture_id"] != self.entry["id"] or detector not in DETECTORS
                    or not math.isfinite(row["score"])
                    or row["threshold"] != self.info["thresholds"][detector]
                    or row["alert"] != (row["score"] >= row["threshold"])):
                raise ValueError(f"{self.directory}: invalid score row")
            counts[detector] += 1
            yield row
        if any(counts[name] != self.info["counts"]["scores"][name] for name in DETECTORS):
            raise ValueError(f"{self.directory}: score counts differ from run.json")

    def packets(self):
        if not self.info["packets_exported"]:
            raise ValueError(f"{self.directory}: Zeek annotations require score --packets")
        count, previous_index, previous_time = 0, 0, 0
        for row in rows(self.directory / "packets.jsonl"):
            stamp = int(row["timestamp_ns"])
            index = row["packet_index"]
            if row["capture_id"] != self.entry["id"] or index <= previous_index or stamp < previous_time:
                raise ValueError(f"{self.directory}: unordered packet rows or inconsistent capture id")
            count += 1
            previous_index, previous_time = index, stamp
            yield row
        if count != self.info["counts"]["accepted"]:
            raise ValueError(f"{self.directory}: packet count differs from run.json")


def flow_key(protocol, source, source_port, destination, destination_port):
    a = (ipaddress.IPv4Address(source), int(source_port))
    b = (ipaddress.IPv4Address(destination), int(destination_port))
    if not 0 <= a[1] <= 65535 or not 0 <= b[1] <= 65535:
        raise ValueError("invalid port")
    return protocol, min(a, b), max(a, b)


@dataclass
class Flow:
    uid: str
    start: int
    end: int | None
    label: bool | None
    protocol: int


@dataclass
class Timeline:
    flows: list
    pending: int = 0
    active: list = field(default_factory=list)
    incomplete_until: int | float = -math.inf

    def match(self, timestamp):
        # Zeek commonly exports microsecond precision, including a rounded duration.
        tolerance = 1000
        while self.pending < len(self.flows) and self.flows[self.pending].start <= timestamp + tolerance:
            start = self.flows[self.pending].start
            incomplete = False
            while self.pending < len(self.flows) and self.flows[self.pending].start == start:
                flow = self.flows[self.pending]
                if flow.end is None:
                    incomplete = True
                else:
                    heapq.heappush(self.active, (flow.end, self.pending))
                self.pending += 1
            if incomplete:
                self.incomplete_until = self.flows[self.pending].start if self.pending < len(self.flows) else math.inf
        while self.active and self.active[0][0] < timestamp - tolerance:
            heapq.heappop(self.active)
        if len(self.active) > 1:
            return "ambiguous", None
        if timestamp < self.incomplete_until:
            return "incomplete", None
        if not self.active:
            return "unmatched", None
        flow = self.flows[self.active[0][1]]
        return ("incomplete", None) if flow.label is None else ("matched", flow)


def zeek_time(value):
    decimal = Decimal(value) * NS
    if not decimal.is_finite() or decimal != decimal.to_integral_value() or decimal < 0:
        raise ValueError(f"invalid Zeek time {value}")
    return int(decimal)


def zeek_fields(line, separator):
    parts = line.rstrip("\r\n").split(separator)
    # The label columns can appear after a run of spaces in a tab-separated row.
    return [value for part in parts for value in (part.split() if " " in part.strip() else [part.strip()])]


def read_zeek(path):
    separator = "\t"
    required = {"ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto", "duration", "label"}
    fields, flows, timeline = None, {}, defaultdict(list)
    counts = Counter()
    protocols = {"tcp": 6, "udp": 17}
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            if line.startswith("#separator "):
                separator = bytes(line.split(maxsplit=1)[1].strip(), "ascii").decode("unicode_escape")
                if not separator:
                    raise ValueError(f"{path}: empty Zeek separator")
            elif line.startswith("#fields"):
                fields = zeek_fields(line, separator)[1:]
                if not required.issubset(fields):
                    raise ValueError(f"{path}: Zeek header lacks {sorted(required - set(fields))}")
            elif line.strip() and not line.startswith("#"):
                if not fields:
                    raise ValueError(f"{path}: missing Zeek fields header")
                counts["rows"] += 1
                values = zeek_fields(line, separator)
                if len(values) != len(fields):
                    counts["incomplete"] += 1
                    continue
                row = dict(zip(fields, values))
                protocol = protocols.get(row["proto"])
                if protocol is None:
                    counts["unsupported"] += 1
                    continue
                try:
                    key = flow_key(protocol, row["id.orig_h"], row["id.orig_p"],
                                   row["id.resp_h"], row["id.resp_p"])
                    start = zeek_time(row["ts"])
                except (ValueError, ArithmeticError):
                    counts["incomplete"] += 1
                    continue
                end = None
                if row["duration"] not in ("-", "(empty)", ""):
                    try:
                        end = start + zeek_time(row["duration"])
                    except (ValueError, ArithmeticError):
                        counts["invalid_duration"] += 1
                elif (row.get("orig_pkts"), row.get("resp_pkts")) in (("1", "0"), ("0", "1")):
                    end = start
                label = LABELS.get(row["label"].lower())
                uid = row["uid"]
                if uid in ("", "-", "(empty)"):
                    counts["incomplete"] += 1
                    continue
                if uid in flows:
                    raise ValueError(f"{path}: duplicate Zeek uid {uid}")
                flow = Flow(uid, start, end, label, protocol)
                flows[uid] = flow
                timeline[key].append(flow)
                counts["incomplete" if end is None or label is None else "labeled"] += 1
    if not fields:
        raise ValueError(f"{path}: missing Zeek fields header")
    return flows, {key: Timeline(sorted(group, key=lambda flow: flow.start))
                   for key, group in timeline.items()}, counts


class PacketMatches:
    def __init__(self, packets, timelines, counts, details=None):
        self.rows = iter(packets)
        self.timelines = timelines
        self.counts = counts
        self.pending = {}
        self.flows = set()
        self.first_packet = {} if details is not None else None
        self.index = 0

    def through(self, index):
        while self.index < index:
            packet = next(self.rows, None)
            if packet is None:
                if index == math.inf:
                    return
                raise ValueError(f"score refers to packet {index} beyond packet export")
            self.index = packet["packet_index"]
            status, flow = "unsupported", None
            if "src_port" in packet and "dst_port" in packet:
                key = flow_key(packet["protocol"], packet["src"], packet["src_port"],
                               packet["dst"], packet["dst_port"])
                timeline = self.timelines.get(key)
                status, flow = timeline.match(int(packet["timestamp_ns"])) if timeline else ("unmatched", None)
            self.counts[status] += 1
            if flow is not None:
                self.flows.add(flow.uid)
                if self.first_packet is not None:
                    self.first_packet.setdefault(flow.uid, self.index)
            if index != math.inf:
                self.pending[self.index] = (status, flow)

    def get(self, index):
        if index not in self.pending:
            raise ValueError(f"score refers to unavailable packet {index}")
        return self.pending[index]

    def discard(self, index):
        self.pending = {key: value for key, value in self.pending.items() if key > index}


def benign_exposure(run, metrics):
    if run.entry.get("benign_capture") or run.entry.get("label", "").lower() == "benign":
        for detector, metric in metrics.items():
            metric.benign_alerts += run.info["counts"]["alerts"][detector]
            metric.benign_exposure += run.duration


def count_eof(run_score, metrics):
    if run_score.get("reason") == "eof" and run_score["alert"]:
        metrics[run_score["detector"]].eof_alerts += 1


def remember_first(alarms, key, time_ns):
    alarms[key] = min(time_ns, alarms.get(key, time_ns))


def evaluate_zeek(run, root, metrics, matching, units, details=None):
    log = root / run.entry["zeek"]
    flows, timelines, counts = read_zeek(log)
    matching["flows"].update(counts)
    packets = PacketMatches(run.packets(), timelines, matching["packets"], details)
    pst_scores, pst_alerts, som_alerts = {}, {}, {}
    som_eof = set()
    pst_observations = defaultdict(list) if details is not None else None
    capture = run.entry["id"]
    record_unit = units.scope(("capture", run.entry["group"], run.entry["pcap_sha256"]))
    for score in run.scores():
        count_eof(score, metrics)
        if score["detector"] == "pst":
            index = score["packet_index"]
            packets.through(index)
            status, flow = packets.get(index)
            if flow is None:
                matching["pst_scores"]["unknown"] += 1
                if details is not None:
                    details({"detector": "pst", "unit_type": "packet", "unit_id": index,
                             "capture_id": capture, "eligible": False, "scored": True,
                             "predicted": score["alert"],
                             "observation_ids": [score["observation_id"]], "packet_indices": [index],
                             "reason": status})
                continue
            matching["pst_scores"]["matched"] += 1
            pst_scores[flow.uid] = max(score["score"], pst_scores.get(flow.uid, -math.inf))
            if pst_observations is not None:
                pst_observations[flow.uid].append(score["observation_id"])
            if score["alert"]:
                remember_first(pst_alerts, flow.uid, int(score["timestamp_ns"]))
            continue

        indices = score["packet_indices"]
        packets.through(indices[-1])
        window = [packets.get(index)[1] for index in indices]
        packets.discard(indices[-1])
        labels = {flow.label for flow in window if flow is not None}
        mixed = len(labels) == 2
        incomplete = None in window
        if mixed:
            matching["windows"]["mixed"] += 1
        if incomplete:
            matching["windows"]["incomplete"] += 1
            metrics["som"].unknown += 1
        unit = None
        if details is not None:
            unit = {"detector": "som", "unit_type": "window", "unit_id": score["observation_id"],
                    "capture_id": capture, "observation_ids": [score["observation_id"]],
                    "packet_indices": indices, "mixed": mixed, "incomplete": incomplete}
        if len(labels) != 1 or incomplete:
            metrics["som"].inapplicable += 1
            if details is not None:
                details(dict(unit, eligible=False, scored=True, predicted=score["alert"],
                             reason="incomplete" if incomplete else "mixed"))
            continue
        matching["windows"]["clean"] += 1
        actual = labels.pop()
        record_unit("som", indices, score["first_ns"], score["last_ns"], score["closed_ns"], actual)
        metrics["som"].observe(actual, score["alert"], details, unit)
        if actual and score["alert"]:
            for flow in window:
                if score["reason"] == "eof":
                    som_eof.add(flow.uid)
                else:
                    remember_first(som_alerts, flow.uid, int(score["closed_ns"]))

    packets.through(math.inf)
    matching["flows"]["matched"] += len(packets.flows)
    matching["flows"]["labeled_without_match"] += counts["labeled"] - len(packets.flows)
    for uid, flow in flows.items():
        matched = uid in packets.flows
        if not matched and flow.label is True:
            matching["flows"]["malicious_without_match"] += 1
        if flow.protocol == 6:
            unit = None
            if details is not None:
                unit = {"detector": "pst", "unit_type": "flow", "unit_id": uid, "capture_id": capture,
                        "start_ns": str(flow.start), "end_ns": str(flow.end) if flow.end is not None else None,
                        "observation_ids": pst_observations.get(uid, []),
                        "packet_indices": [packets.first_packet[uid]] if matched else []}
            if matched:
                maximum = pst_scores.get(uid)
                threshold = run.info["thresholds"]["pst"]
                predicted = maximum >= threshold if maximum is not None else None
                record_unit("pst", uid, flow.start, flow.end, flow.label)
                metrics["pst"].observe(flow.label, predicted, details, unit)
            elif flow.label is None or flow.end is None:
                metrics["pst"].unknown += 1
            else:
                metrics["pst"].inapplicable += 1
            if not matched and details is not None:
                reason = "incomplete" if flow.label is None or flow.end is None else "no_unique_match"
                details(dict(unit, actual=flow.label, eligible=False, scored=False, reason=reason))
        if matched and flow.label:
            if flow.protocol == 6:
                metrics["pst"].episode(flow.start, pst_alerts.get(uid))
            metrics["som"].episode(flow.start, som_alerts.get(uid), uid in som_eof)
    benign_exposure(run, metrics)
    return fingerprint(log)


def evaluate_scenarios(runs, metrics, coverage, units, details=None, slices=None):
    grouped = defaultdict(list)
    for run in runs:
        grouped[run.entry["group"]].append(run)
    for group, parts in grouped.items():
        group_metrics = {name: Metrics() for name in DETECTORS}
        labels = {run.entry["label"].lower() for run in parts}
        if len(labels) != 1 or not labels <= LABELS.keys():
            raise ValueError(f"{group}: expected a consistent benign or malicious scenario label")
        label = labels.pop()
        eligible, alerted, scored = set(), set(), set()
        for run in parts:
            capture_metrics = {name: Metrics() for name in DETECTORS}
            counts = run.info["counts"]
            coverage[label].update({"captures": 1, "records": counts["records"], "accepted": counts["accepted"],
                                    "captures_without_ipv4": int(not counts["accepted"]),
                                    "duration_ns": run.duration})
            if counts["tcp_packets"]:
                eligible.add("pst")
            if counts["accepted"]:
                eligible.add("som")
            for row in run.scores():
                count_eof(row, capture_metrics)
                scored.add(row["detector"])
                if row["alert"]:
                    alerted.add(row["detector"])
            benign_exposure(run, capture_metrics)
            if slices is not None:
                slices.add_capture(run, capture_metrics)
            for name in DETECTORS:
                group_metrics[name].merge(capture_metrics[name])
        coverage[label]["groups"] += 1
        record_unit = units.scope(("scenario", group, sorted(run.entry["pcap_sha256"] for run in parts)))
        for detector, metric in group_metrics.items():
            unit = None
            if details is not None:
                unit = {"detector": detector, "unit_type": "scenario", "unit_id": group, "group": group,
                        "captures": [run.entry["id"] for run in parts]}
            if detector in eligible:
                record_unit(detector, LABELS[label])
                metric.observe(LABELS[label], detector in alerted if detector in scored else None, details, unit)
                if LABELS[label]:
                    metric.episode(None, None)
            else:
                metric.inapplicable += 1
                if details is not None:
                    details(dict(unit, actual=LABELS[label], eligible=False, scored=False,
                                 reason="no_eligible_packets"))

        if slices is not None:
            slices.add_group(parts, group_metrics)
        for name in DETECTORS:
            metrics[name].merge(group_metrics[name])


def evaluate_scenario_captures(runs, _root, metrics, _matching, coverage, units, details, slices):
    evaluate_scenarios(runs, metrics, coverage, units, details, slices)


def evaluate_zeek_captures(runs, root, metrics, matching, _coverage, units, details, slices):
    for run in runs:
        capture_metrics = {name: Metrics() for name in DETECTORS}
        local_matching = defaultdict(Counter)
        run.entry["zeek_sha256"] = evaluate_zeek(run, root, capture_metrics, local_matching, units, details)
        for name, counts in local_matching.items():
            matching[name].update(counts)
        if slices is not None:
            slices.add_capture(run, capture_metrics, local_matching)
            slices.add_group([run], capture_metrics)
        for name in DETECTORS:
            metrics[name].merge(capture_metrics[name])


class EvaluationSlices:
    def __init__(self):
        self.captures = []
        self.groups = {}

    def add_capture(self, run, metrics, matching=None):
        self.captures.append({
            "id": run.entry["id"], "group": run.entry["group"],
            "pcap_sha256": run.entry["pcap_sha256"], "duration_ns": str(run.duration),
            "accepted": run.info["counts"]["accepted"], "records": run.info["counts"]["records"],
            "alerts": run.info["counts"]["alerts"], "matching": matching,
            "detectors": {name: metric.report() for name, metric in metrics.items()},
        })

    def add_group(self, runs, metrics):
        group = runs[0].entry["group"]
        entries, totals = self.groups.setdefault(group, ([], {name: Metrics() for name in DETECTORS}))
        entries.extend(run.entry for run in runs)
        for name in DETECTORS:
            totals[name].merge(metrics[name])

    def clusters(self):
        # Shared provenance joins groups transitively before any resampling.
        components = {}
        for group, (entries, totals) in sorted(self.groups.items()):
            keys = {(name, entry[name]) for entry in entries
                    for name in ("device", "source_capture", "dependency_group", "pcap_sha256")
                    if name in entry}
            joined = [key for key, (related, _) in components.items() if not keys.isdisjoint(related)]
            members = [(group, entries, totals)]
            for key in joined:
                related, previous = components.pop(key)
                keys.update(related)
                members.extend(previous)
            components[group] = keys, members
        result = []
        for _, members in components.values():
            groups, captures = [], []
            totals = {name: Metrics() for name in DETECTORS}
            for group, entries, metrics in sorted(members, key=lambda member: member[0]):
                groups.append(group)
                captures.extend(entry["id"] for entry in entries)
                for name in DETECTORS:
                    totals[name].merge(metrics[name])
            key = digest([(group, sorted(entry["pcap_sha256"] for entry in entries))
                          for group, entries, _ in sorted(members, key=lambda member: member[0])])
            result.append({"key": key, "groups": groups, "captures": sorted(captures),
                           "detectors": {name: metric.report() for name, metric in totals.items()}})
        return sorted(result, key=lambda cluster: cluster["key"])

    def report(self, aggregate, report_hash):
        return {
            "format_version": 1,
            "report_sha256": report_hash,
            "cohort": aggregate["comparison"]["cohort"],
            "label_format": aggregate["label_format"],
            "captures": self.captures,
            "group_key_method": "manifest-group-v1; connected provenance by device, source, dependency or PCAP hash",
            "groups": [{"id": group, "captures": [entry["id"] for entry in entries],
                        "detectors": {name: metric.report() for name, metric in totals.items()}}
                       for group, (entries, totals) in sorted(self.groups.items())],
            "clusters": self.clusters(),
        }


def validate_scenario_capture(entry, labels):
    label = entry.get("label", "").lower()
    key = (entry["dataset"], entry["version"], entry["group"])
    if label not in LABELS or labels.setdefault(key, label) != label:
        raise ValueError(f"{entry['id']}: expected a consistent benign or malicious scenario label")


def validate_zeek_capture(entry, _labels):
    log = entry.get("zeek")
    if not isinstance(log, str) or not log:
        raise ValueError(f"{entry['id']}: expected a Zeek log path")


@dataclass(frozen=True)
class AnnotationAdapter:
    evaluate: Callable
    validate_capture: Callable
    unit_names: dict[str, str]
    unit_rules: dict[str, tuple[str, str]]
    annotation_file: str | None = None


ANNOTATION_ADAPTERS = {
    "scenario": AnnotationAdapter(
        evaluate_scenario_captures,
        validate_scenario_capture,
        dict.fromkeys(DETECTORS, "original scenario (any alert across capture chunks)"),
        {"pst": ("scenario", "scenario-tcp-v1"), "som": ("scenario", "scenario-ipv4-v1")},
    ),
    "zeek": AnnotationAdapter(
        evaluate_zeek_captures,
        validate_zeek_capture,
        {"pst": "uniquely matched IPv4 TCP flow (maximum score)", "som": "clean ADS window"},
        {"pst": ("flow", "zeek-unique-tcp-flow-v1"), "som": ("window", "zeek-clean-window-v1")},
        annotation_file="zeek",
    ),
}


def cohort_fingerprint(entries, root):
    fingerprints = []
    for entry in entries:
        zeek = entry.get("zeek_sha256")
        annotation_file = ANNOTATION_ADAPTERS[entry["label_format"]].annotation_file
        if annotation_file and zeek is None:
            log = entry.get(annotation_file)
            if not isinstance(log, str) or not log:
                return None
            try:
                zeek = fingerprint(root / log)
            except OSError:
                return None
        identity = {key: entry.get(key) for key in ("dataset", "version", "split", "group", "device",
                                                   "label_format", "label_source", "label_version", "pcap_sha256")}
        identity.update({key: entry[key] for key in ("source_capture", "dependency_group") if key in entry})
        label = entry.get("label", "").lower()
        identity.update(zeek_sha256=zeek, label=label, benign=bool(entry.get("benign_capture") or label == "benign"))
        fingerprints.append(digest(identity))
    return digest(sorted(fingerprints))


def recorded_identity(runs, field, pattern):
    value = runs[0].info.get(field)
    if any(run.info.get(field) != value for run in runs):
        return None, "mixed"
    if isinstance(value, str) and re.fullmatch(pattern, value):
        return value, "known"
    return None, "unknown"


def comparison_metadata(planned, entries, runs, units, metrics, root, adapter):
    configuration = runs[0].info
    revision, revision_status = recorded_identity(runs, "revision", r"[a-f0-9]{7,64}")
    evaluator, evaluator_status = recorded_identity(runs, "evaluator_sha256", r"[a-f0-9]{64}")
    evaluated = cohort_fingerprint(entries, root)
    complete = len(planned) == len(entries)
    return {
        "format_version": 1,
        "method": "dataset-evaluation-v1",
        "false_alerts_method": "wholly-benign-captures-including-eof-v1",
        "configuration": {
            "revision": revision,
            "revision_status": revision_status,
            "evaluator_sha256": evaluator,
            "evaluator_status": evaluator_status,
            "feature_version": configuration["feature_version"],
            "parameters": configuration["parameters"],
            "thresholds": configuration["thresholds"],
            "profile_sha256": [file["sha256"] for file in configuration["inputs"]["profile"]],
        },
        "cohort": {
            "planned": len(planned), "evaluated": len(entries),
            "status": "complete" if complete else "partial",
            "planned_sha256": evaluated if complete else cohort_fingerprint(planned, root),
            "evaluated_sha256": evaluated,
        },
        "units": units.report(adapter.unit_rules, metrics),
    }


def report(experiment, dataset, split, details=None, captures=None, slices=None):
    planned = [entry for entry in read_experiment(experiment) if entry["dataset"] == dataset and entry["split"] == split]
    entries = [entry for entry in planned if captures is None or entry["id"] in captures]
    if captures is not None and {entry["id"] for entry in entries} != captures:
        raise ValueError("the explicitly selected captures must belong to the requested dataset and split")
    if not entries or len({(entry["version"], entry["label_format"]) for entry in entries}) != 1:
        raise ValueError("select captures with one dataset version and annotation format")
    label_format = entries[0]["label_format"]
    adapter = ANNOTATION_ADAPTERS[label_format]
    runs = [Run.load(experiment.parent, entry) for entry in entries]
    configuration = runs[0].info
    for run in runs:
        if (run.info["feature_version"] != configuration["feature_version"]
                or run.info["parameters"] != configuration["parameters"]
                or run.info["thresholds"] != configuration["thresholds"]
                or [file["sha256"] for file in run.info["inputs"]["profile"]]
                != [file["sha256"] for file in configuration["inputs"]["profile"]]):
            raise ValueError("all captures in a report must use the same model profile and feature version")
    metrics = {name: Metrics() for name in DETECTORS}
    eligible_units = EligibleUnits()
    matching, coverage = defaultdict(Counter), defaultdict(Counter)
    adapter.evaluate(runs, experiment.parent, metrics, matching, coverage, eligible_units, details, slices)
    return {
        "dataset": dataset,
        "version": entries[0]["version"],
        "split": split,
        "label_format": label_format,
        "captures": [dict(run.entry, counts=run.info["counts"], duration_ns=str(run.duration),
                          score_sha256=run.info["score_sha256"], revision=run.info["revision"])
                     for run in runs],
        "profile_sha256": [file["sha256"] for file in configuration["inputs"]["profile"]],
        "input": {
            "records": sum(run.info["counts"]["records"] for run in runs),
            "accepted": sum(run.info["counts"]["accepted"] for run in runs),
            "scores": {name: sum(run.info["counts"]["scores"][name] for run in runs) for name in DETECTORS},
            "summed_capture_duration_ns": str(sum(run.duration for run in runs)),
        },
        "coverage_by_class": {label: dict(stats, duration_ns=str(stats["duration_ns"]))
                              for label, stats in coverage.items()},
        "matching": matching,
        "rules": {
            "no_score": "eligible observations with no score predict negative",
            "duration": "sum of original first-to-last record spans of the relevant capture files",
            "false_alerts": "all detector alerts on wholly benign captures, including EOF",
            "latency": "Matched malicious Zeek flow start to the first non-EOF alert. CIC starts are unavailable.",
        },
        "detectors": {name: dict(metric.report(), unit=adapter.unit_names[name], threshold=configuration["thresholds"][name])
                      for name, metric in metrics.items()},
        "comparison": comparison_metadata(planned, entries, runs, eligible_units, metrics, experiment.parent, adapter),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("experiment", type=Path)
    parser.add_argument("--dataset", help="Dataset identifier from the experiment file.")
    parser.add_argument("--split", choices=("train", "validation", "test"), default="test")
    parser.add_argument("--capture", action="append", help="Explicit capture selection (repeatable).")
    parser.add_argument("--validate-only", action="store_true", help="Check the experiment before running scores.")
    parser.add_argument("--details", type=Path, help="Write version 1 JSONL for observation drill-down.")
    parser.add_argument("--report", type=Path, help="Write the aggregate JSON to a file instead of stdout.")
    parser.add_argument("--slices", type=Path, help="Write capture and group metrics bound to the report bytes.")
    args = parser.parse_args()
    if not args.validate_only and args.dataset is None:
        parser.error("--dataset is required")
    outputs = [path.resolve() for path in (args.report, args.details, args.slices) if path]
    if len(set(outputs)) != len(outputs) or (args.slices and not args.report):
        parser.error("--slices requires --report and each output must have a distinct path")
    temporary = None
    try:
        if args.validate_only:
            validate_captures(args.experiment)
            return
        with ExitStack() as cleanup:
            details = None
            if args.details:
                stream = cleanup.enter_context(tempfile.NamedTemporaryFile(
                    mode="w", encoding="utf-8", dir=args.details.parent, delete=False))
                temporary = Path(stream.name)

                def details(row):
                    stream.write(json.dumps(row, allow_nan=False, separators=(",", ":")) + "\n")

                details({"format_version": 1, "type": "header"})
            slices = EvaluationSlices() if args.slices else None
            result = report(args.experiment, args.dataset, args.split, details,
                            set(args.capture) if args.capture else None, slices)
        if temporary is not None:
            temporary.replace(args.details)
        document = json.dumps(result, sort_keys=True, indent=2, allow_nan=False)
        if args.report:
            args.report.write_text(document + "\n", encoding="utf-8")
            if slices is not None:
                encoded = json.dumps(slices.report(result, fingerprint(args.report)), allow_nan=False, sort_keys=True)
                with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=args.slices.parent,
                                                 delete=False) as stream:
                    slice_file = Path(stream.name)
                    try:
                        stream.write(encoded + "\n")
                        stream.flush()
                        slice_file.replace(args.slices)
                    finally:
                        slice_file.unlink(missing_ok=True)
        else:
            print(document)
    except (OSError, KeyError, TypeError, ValueError, ArithmeticError) as error:
        parser.exit(1, f"{args.experiment}: {error}\n")
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def validate_captures(experiment):
    labels = {}
    for entry in read_experiment(experiment):
        ANNOTATION_ADAPTERS[entry["label_format"]].validate_capture(entry, labels)


if __name__ == "__main__":
    main()
