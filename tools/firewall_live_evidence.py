"""Validate and correlate evidence from an isolated Firewall experiment."""

from collections import Counter, defaultdict
import json
import math
from pathlib import Path
import re
import statistics

from dataset_evaluation import canonical, digest, ratio

MODES = {"monitoring", "fixed", "automatic"}
STATUSES = {"complete", "partial", "failed", "interrupted"}
OUTCOMES = ("delivered", "blocked", "undetermined")
LOSS_FIELDS = ("kernel_losses", "ring_skips", "capture_queue_losses", "score_queue_losses")
SOURCES = {
    "sent": "sender", "received": "receiver", "ingress": "kernel", "verdict": "kernel",
    "alert": "device", "rule_linked": "device", "rule_applied": "device", "statistics": "device",
}
SHA256 = re.compile("[a-f0-9]{64}")
ID = re.compile(r"[a-zA-Z0-9_.-]{1,96}")
MAX_MESSAGES = 4096
MAX_RECORDS = 32 * MAX_MESSAGES
MAX_BYTES = 16 * 1024 * 1024
INTERVAL = {"method": "paired-cluster-percentile-v1", "seed": 20231223, "replicates": 2000,
            "min_pairs": 10, "minimum_valid_fraction": 0.95, "confidence": 0.95}


class ObservationError(ValueError):
    """A field or an evidence file violates the live stand contract."""


def check(condition, name):
    if not condition:
        raise ObservationError(name)


def one_of(value, options):
    return isinstance(value, str) and value in options


def identifier(value):
    return isinstance(value, str) and ID.fullmatch(value) is not None


def integer(value, minimum=0, maximum=2**53 - 1):
    return type(value) is int and minimum <= value <= maximum


def is_hash(value):
    return isinstance(value, str) and SHA256.fullmatch(value) is not None


def finite_scalar(value):
    return identifier(value) or type(value) is bool or integer(value, -(2**53 - 1)) or (
        type(value) is float and math.isfinite(value)
    )


def read_json(path):
    with path.open("rb") as stream:
        data = stream.read(MAX_BYTES + 1)
    check(len(data) <= MAX_BYTES, "file_size")
    return json.loads(data)


def load_manifest(value):
    value = read_json(value) if isinstance(value, Path) else value
    check(isinstance(value, dict) and type(value.get("format_version")) is int
          and value["format_version"] == 1, "format_version")
    for key in ("series_id", "run_id", "boot_id"):
        check(identifier(value.get(key)), key)
    if "retry_of" in value:
        check(identifier(value["retry_of"]) and value["retry_of"] != value["run_id"], "retry_of")
    check(one_of(value.get("mode"), MODES), "mode")
    check(integer(value.get("pace_ms"), 0, 10_000), "pace_ms")
    check(integer(value.get("timeout_ms"), 10, 120_000), "timeout_ms")
    factors = value.get("factors")
    check(isinstance(factors, dict) and not factors.keys() & {"mode", "policy_sha256", "profile_sha256"}
          and all(identifier(k) and finite_scalar(v) for k, v in factors.items()),
          "factors")
    context = value.get("environment")
    check(isinstance(context, dict) and one_of(context.get("kind"), {"fixture", "vm"}), "environment.kind")
    for key in ("revision", "kernel", "topology"):
        check(identifier(context.get(key)), f"environment.{key}")
    for key in ("profile_sha256", "policy_sha256", "daemon_sha256", "module_sha256"):
        if key in {"daemon_sha256", "module_sha256"} and context["kind"] == "fixture":
            continue
        check(is_hash(context.get(key)), f"environment.{key}")
    if "dataset_metrics_sha256" in value:
        check(is_hash(value["dataset_metrics_sha256"]), "dataset_metrics_sha256")
    trace = value.get("trace")
    check(isinstance(trace, list) and 0 < len(trace) <= MAX_MESSAGES, "trace")
    ids = set()
    for message in trace:
        check(isinstance(message, dict) and identifier(message.get("id")) and message["id"] not in ids, "trace.id")
        ids.add(message["id"])
        check(identifier(message.get("group")), "trace.group")
        check(one_of(message.get("traffic"), {"ordinary", "target"}), "trace.traffic")
        check(message.get("expected") is None or one_of(message["expected"], OUTCOMES), "trace.expected")
        check(set(message) <= {"id", "group", "traffic", "expected"}, "trace.fields")
    check(value.get("trace_sha256") == digest(trace), "trace_sha256")
    return value


def duration(value):
    return isinstance(value, str) and re.fullmatch(r"\d{1,20}", value) is not None


def validate_event(event, identifiers):
    check(isinstance(event, dict), "event")
    kind = event.get("kind")
    check(one_of(kind, SOURCES) and event.get("source") == SOURCES[kind], "event.source")
    check(identifier(event.get("boot_id")), "event.boot_id")
    check(integer(event.get("sequence"), 1), "event.sequence")
    check(identifier(event.get("clock")) and duration(event.get("at_ns")), "event.clock")
    fields = {"source", "kind", "boot_id", "sequence", "clock", "at_ns"}
    if kind == "statistics":
        counters = event.get("losses")
        check(isinstance(counters, dict) and set(counters) == set(LOSS_FIELDS) and
              all(integer(v) for v in counters.values()), "event.losses")
        fields.add("losses")
    else:
        check(identifier(event.get("message_id")) and event["message_id"] in identifiers, "event.message_id")
        fields.add("message_id")
    if kind in {"alert", "rule_linked", "rule_applied"}:
        check(identifier(event.get("alert_id")), "event.alert_id")
        fields.add("alert_id")
    if kind in {"rule_linked", "rule_applied", "verdict"}:
        check(integer(event.get("rule_id"), -(2**53 - 1)), "event.rule_id")
        fields.add("rule_id")
    if kind == "rule_applied" and "command_id" in event:
        check(identifier(event["command_id"]), "event.command_id")
        fields.add("command_id")
    if kind == "verdict":
        check(one_of(event.get("verdict"), {"accept", "drop"}), "event.verdict")
        fields.add("verdict")
    check(set(event) == fields, "event.fields")


def observations(records, manifest):
    unique, conflicting, affected = {}, set(), set()
    identifiers = {item["id"] for item in manifest["trace"]}
    ignored = 0
    for event in records:
        validate_event(event, identifiers)
        if event["source"] in {"kernel", "device"} and event["boot_id"] != manifest["boot_id"]:
            ignored += 1
            continue
        key = (event["source"], event["boot_id"], event["sequence"])
        existing = unique.setdefault(key, event)
        if existing != event:
            conflicting.add(key)
            affected.update(e["message_id"] for e in (event, existing) if "message_id" in e)
    return [unique[key] for key in sorted(unique) if key not in conflicting], affected, ignored, len(conflicting)


def delay(first, last):
    if first["clock"] != last["clock"]:
        return None
    span = int(last["at_ns"]) - int(first["at_ns"])
    return str(span) if span >= 0 else None


def rule_chain(events):
    alerts = {event["alert_id"]: event for event in events.get("alert", [])}
    if not alerts:
        return None
    if len(alerts) != 1:
        return {"reason": "ambiguous_alert"}
    alert_id, alert = next(iter(alerts.items()))
    links = {event["rule_id"]: event for event in events.get("rule_linked", []) if event["alert_id"] == alert_id}
    chain = {"alert_id": alert_id, "rule_id": None, "applied": False, "apply_delay_ns": None}
    if len(links) != 1:
        return dict(chain, reason="ambiguous_rule" if links else "rule_unlinked")
    rule = next(iter(links))
    chain["rule_id"] = rule
    applied = [event for event in events.get("rule_applied", [])
               if event["alert_id"] == alert_id and event["rule_id"] == rule]
    if not applied:
        return dict(chain, reason="rule_unconfirmed")
    chain["applied"] = True
    if applied[0].get("command_id"):
        chain["command_id"] = applied[0]["command_id"]
    measured = delay(alert, applied[0]) if delay(alert, links[rule]) is not None and (
        delay(links[rule], applied[0]) is not None) else None
    return dict(chain, apply_delay_ns=measured, reason=None if measured is not None else "clock_unverified")


def delivery(events, conflict):
    sent = bool(events.get("sent"))
    received = bool(events.get("received"))
    verdicts = {event["verdict"] for event in events.get("verdict", [])}
    if conflict:
        return "undetermined", "conflicting_observation"
    if not sent:
        return "undetermined", "send_unconfirmed"
    first = events["sent"][0]
    for kind in ("received", "ingress", "verdict"):
        if any(event["clock"] == first["clock"] and delay(first, event) is None
               for event in events.get(kind, [])):
            return "undetermined", "unexpected_time_order"
    if len(verdicts) > 1 or received and "drop" in verdicts:
        return "undetermined", "conflicting_delivery"
    if received:
        return "delivered", None
    if verdicts == {"drop"} and any(delay(ingress, verdict) is not None for ingress in events.get("ingress", [])
                                    for verdict in events["verdict"]):
        return "blocked", None
    return "undetermined", "outcome_unconfirmed"


def delivery_metrics(messages):
    ordinary = [item for item in messages if item["traffic"] == "ordinary"]
    known = [item for item in ordinary if item["outcome"] != "undetermined"]
    blocked = sum(item["outcome"] == "blocked" for item in known)
    ordinary_metrics = {"blocked": blocked, "known": len(known), "planned": len(ordinary)}
    return ordinary_metrics, {
        "ordinary_block_rate": ratio(blocked, len(known), "no_known_ordinary"),
        "ordinary_coverage": ratio(len(known), len(ordinary), "no_ordinary"),
    }


def measured_losses(snapshots):
    if len(snapshots) < 2:
        return {"value": None, "reason": "missing_counters"}
    before, after = snapshots[0], snapshots[-1]
    values = {key: after["losses"][key] - before["losses"][key] for key in LOSS_FIELDS}
    if any(delay(first, last) is None or any(last["losses"][key] < first["losses"][key] for key in LOSS_FIELDS)
           for first, last in zip(snapshots, snapshots[1:])):
        return {"value": None, "reason": "counter_reset_or_clock"}
    return {"value": values, "reason": None, "clock": before["clock"], "span_ns": delay(before, after)}


def delivery_rate(sent, received, status):
    if status != "complete":
        return {"value": None, "reason": "partial_attempt"}
    if not sent or len({event["clock"] for event in sent + received}) != 1:
        return {"value": None, "reason": "no_comparable_clocks"}
    span = max(int(event["at_ns"]) for event in sent + received) - min(int(event["at_ns"]) for event in sent)
    return dict(ratio(len(received) * 10**9, span, "zero_duration"), span_ns=str(span), clock=sent[0]["clock"])


def correlate(manifest, records, status="complete", failure=None):
    check(one_of(status, STATUSES), "status")
    check(failure is None or identifier(failure), "failure")
    check((status == "complete") == (failure is None), "failure")
    check(len(records) <= MAX_RECORDS, "observation_limit")
    records, affected, ignored, conflicts = observations(records, manifest)
    grouped = defaultdict(lambda: defaultdict(list))
    for line, event in enumerate(records, 1):
        grouped[event.get("message_id")][event["kind"]].append((line, event))

    messages, by_group = [], defaultdict(list)
    for item in manifest["trace"]:
        entries = grouped[item["id"]]
        events = {kind: [event for _, event in rows] for kind, rows in entries.items()}
        outcome, reason = delivery(events, item["id"] in affected)
        messages.append(dict(item, outcome=outcome, reason=reason, sent=bool(events.get("sent")),
                             chain=rule_chain(events) if item["id"] not in affected else None,
                             evidence=sorted(line for rows in entries.values() for line, _ in rows)))
        by_group[item["group"]].append(messages[-1])

    counts = Counter(item["outcome"] for item in messages)
    ordinary, metrics = delivery_metrics(messages)
    apply_delays = [int(item["chain"]["apply_delay_ns"]) for item in messages if item["chain"]
                    and item["chain"].get("apply_delay_ns") is not None]
    metrics["rule_apply_delay"] = {"measured": len(apply_delays),
                                   "median_ns": statistics.median(apply_delays) if apply_delays else None,
                                   "reason": None if apply_delays else "no_comparable_clocks"}
    sent = [event for event in records if event["kind"] == "sent"]
    sending_times = sorted(int(event["at_ns"]) for event in sent)
    wall = sending_times[-1] - sending_times[0] if len(sending_times) >= 2 else 0
    same_sender = len({(event["clock"], event["boot_id"]) for event in sent}) == 1
    metrics["offer_rate"] = (dict(ratio((len(sent) - 1) * 10**9, wall, "zero_duration"), span_ns=str(wall))
                             if same_sender else {"value": None, "reason": "no_comparable_clocks", "span_ns": None})
    received = [grouped[item["id"]]["received"][0][1] for item in messages if item["outcome"] == "delivered"]
    metrics["delivery_rate"] = delivery_rate(sent, received, status)
    return {
        "kind": "firewall_live", "format_version": 1, "status": status, "failure": failure,
        **{key: manifest[key] for key in ("series_id", "run_id", "mode", "pace_ms", "timeout_ms",
                                         "factors", "trace_sha256", "environment")},
        "retry_of": manifest.get("retry_of"), "dataset_metrics": None,
        "totals": {"planned": len(messages), "sent": sum(item["sent"] for item in messages),
                   **{key: counts[key] for key in OUTCOMES}},
        "sent_order": [event["message_id"] for event in sent],
        "ordinary": ordinary, "metrics": metrics, "messages": messages,
        "groups": {group: delivery_metrics(items)[0] for group, items in sorted(by_group.items())},
        "losses": measured_losses([event for _, event in grouped[None]["statistics"]]),
        "ignored_old_boot": ignored, "conflicting_observations": conflicts, "evidence_count": len(records),
        "evidence_sha256": digest(records),
    }


def draw(random):
    random ^= (random << 13) & 0xFFFFFFFF
    random ^= random >> 17
    return random ^ ((random << 5) & 0xFFFFFFFF)


def quantile(values, fraction):
    index = (len(values) - 1) * fraction
    lower, upper = math.floor(index), math.ceil(index)
    return values[lower] + (values[upper] - values[lower]) * (index - lower)


def paired_interval(control, candidate):
    result = dict(INTERVAL, pairs=0, valid_replicates=0, bounds_pp=None)
    if control.keys() != candidate.keys():
        return dict(result, reason="different_groups")
    pairs = [(control[key], candidate[key]) for key in sorted(control)
             if control[key][1] or candidate[key][1]]
    result["pairs"] = len(pairs)
    if len(pairs) < INTERVAL["min_pairs"]:
        return dict(result, reason="insufficient_pairs")
    random, deltas = INTERVAL["seed"], []
    for _ in range(INTERVAL["replicates"]):
        c_num = c_den = k_num = k_den = 0
        for _ in pairs:
            random = draw(random)
            (cn, cd), (kn, kd) = pairs[(random * len(pairs)) >> 32]
            c_num += cn
            c_den += cd
            k_num += kn
            k_den += kd
        if c_den and k_den:
            deltas.append(100 * (k_num / k_den - c_num / c_den))
    result["valid_replicates"] = len(deltas)
    if len(deltas) < INTERVAL["replicates"] * INTERVAL["minimum_valid_fraction"]:
        return dict(result, reason="insufficient_replicates")
    deltas.sort()
    return dict(result, bounds_pp=[quantile(deltas, 0.025), quantile(deltas, 0.975)], reason=None)


def compare(control, candidate, factor):
    result = {"kind": "firewall_live_comparison", "format_version": 1, "factor": factor,
              "control": control["run_id"], "candidate": candidate["run_id"],
              "control_report_sha256": digest(control), "candidate_report_sha256": digest(candidate),
              "compatible": False, "reason": None, "delta": None, "interval": None}
    if control["run_id"] == candidate["run_id"]:
        return dict(result, reason="same_attempt")
    if control["status"] != "complete" or candidate["status"] != "complete":
        return dict(result, reason="partial_attempt")
    for key in ("series_id", "trace_sha256", "pace_ms", "timeout_ms"):
        if control[key] != candidate[key]:
            return dict(result, reason=f"different_{key}")
    for key in ("kind", "revision", "kernel", "topology", "daemon_sha256", "module_sha256"):
        if control["environment"].get(key) != candidate["environment"].get(key):
            return dict(result, reason=f"different_{key}")
    left = dict(control["factors"], mode=control["mode"],
                **{key: control["environment"][key] for key in ("profile_sha256", "policy_sha256")})
    right = dict(candidate["factors"], mode=candidate["mode"],
                 **{key: candidate["environment"][key] for key in ("profile_sha256", "policy_sha256")})
    if {key for key in left.keys() | right.keys() if left.get(key) != right.get(key)} != {factor}:
        return dict(result, reason="different_factors")
    if any(report["sent_order"] != [item["id"] for item in report["messages"]]
           for report in (control, candidate)):
        return dict(result, reason="different_observed_input")
    before, after = (report["metrics"]["ordinary_block_rate"]["value"] for report in (control, candidate))
    known = [{item["id"] for item in report["messages"]
              if item["traffic"] == "ordinary" and item["outcome"] != "undetermined"} for report in (control, candidate)]
    if known[0] != known[1]:
        return dict(result, reason="different_known_ordinary")
    delta = None if before is None or after is None else 100 * (after - before)
    groups = [{key: (value["blocked"], value["known"]) for key, value in report["groups"].items()}
              for report in (control, candidate)]
    return dict(result, compatible=True, delta={"ordinary_block_rate_pp": delta,
                                                "reason": "zero_denominator" if delta is None else None},
                interval=paired_interval(*groups))


def canonical_observations(manifest, records):
    """The evidence file uses exactly the stable rows referenced by the report."""
    normalized, *_ = observations(records, manifest)
    return b"".join(canonical(event) + b"\n" for event in normalized)


def valid_report(value):
    """Require the fields used by comparison before consuming an exported report."""
    check(isinstance(value, dict) and value.get("kind") == "firewall_live"
          and value.get("format_version") == 1, "report_version")
    for key in ("run_id", "series_id"):
        check(identifier(value.get(key)), f"report.{key}")
    check(is_hash(value.get("trace_sha256")), "report.trace_sha256")
    check(one_of(value.get("status"), STATUSES) and one_of(value.get("mode"), MODES), "report.status_or_mode")
    for key in ("totals", "factors", "metrics", "groups", "environment"):
        check(isinstance(value.get(key), dict), f"report.{key}")
    for key in ("pace_ms", "timeout_ms"):
        check(integer(value.get(key)), f"report.{key}")
    for key in ("profile_sha256", "policy_sha256"):
        check(is_hash(value["environment"].get(key)), f"report.environment.{key}")
    messages = value.get("messages")
    check(isinstance(messages, list) and 0 < len(messages) <= MAX_MESSAGES and all(
        isinstance(m, dict) and identifier(m.get("id")) and identifier(m.get("group")) and type(m.get("sent")) is bool
        and one_of(m.get("traffic"), {"ordinary", "target"}) and one_of(m.get("outcome"), OUTCOMES)
        and (m["sent"] or m["outcome"] == "undetermined") for m in messages
    ) and len({item["id"] for item in messages}) == len(messages), "report.messages")
    check(value["totals"].get("sent") == sum(message["sent"] for message in messages)
          and value["totals"].get("planned") == len(messages), "report.totals")
    trace = [{key: item[key] for key in ("id", "group", "traffic", "expected") if key in item} for item in messages]
    check(digest(trace) == value["trace_sha256"], "report.trace_sha256")
    sent_order = value.get("sent_order")
    check(isinstance(sent_order, list) and all(identifier(item) for item in sent_order) and
          set(sent_order) == {item["id"] for item in messages if item["sent"]}, "report.sent_order")
    groups = defaultdict(list)
    for message in messages:
        groups[message["group"]].append(message)
    _, derived = delivery_metrics(messages)
    check(derived["ordinary_block_rate"] == value["metrics"].get("ordinary_block_rate"), "report.metrics_totals")
    check(value["groups"] == {key: delivery_metrics(items)[0] for key, items in groups.items()}, "report.groups")
    return value
