"""Recalculate the v1 calibration trace independently of the Java analyzer."""

import argparse
import json
import math
import statistics
from pathlib import Path


def distribution(values):
    data = sorted(values)
    count = len(data)

    def percentile(p):
        return data[math.ceil(count * p / 1000) - 1]

    tails = {k: (1000 - p) * count // 1000 for k, p in zip(("p50", "p95", "p99", "p999"), (500, 950, 990, 999))}
    quantiles = dict.fromkeys(("min", "p50", "p95", "p99", "p999", "max", "iqr"))
    if data:
        for key, p in zip(quantiles, (1, 500, 950, 990, 999, 1000)):
            quantiles[key] = str(data[0] if key == "min" else percentile(p))
        quantiles["iqr"] = str(percentile(750) - percentile(250))
    return dict(count=count, mean=statistics.fmean(data) if data else None,
                sampleSd=statistics.stdev(data) if count > 1 else None,
                tailCounts=tails, smallTail=[k for k in tails if tails[k] < 10], **quantiles)


def report(source):
    # This fixture has one sender record per planned ID, no retries and two unrelated clocks.
    rows = [r for line in source.read_bytes().splitlines() if (r := json.loads(line))["phase"] == "measure"]

    def key(row):
        return tuple(row[k] for k in ("study_id", "variant_id", "run_id", "attempt_id", "source_id", "stream_id",
                                     "sequence", "direction", "correlation_id", "operation", "send_index"))

    plans = {key(r): r for r in rows if r["role"] == "sender"}
    sent = {k: r for k, r in plans.items() if "submitted_ns" in r}
    received = [r for r in rows if r["role"] == "receiver" and r["content_verified"] and "handled_ns" in r]
    delivered = {key(r): r for r in received if not r["duplicate"]}
    confirmed = {k: r for k, r in sent.items() if r["ack_level"] in ("handler", "commit", "effect")
                 and r["content_verified"] and int(r["ack_received_ns"]) <= 10500}
    if not confirmed.keys() <= delivered.keys() <= sent.keys() or len(plans) != 100:
        raise ValueError("ID balance")
    if any(sent[k]["clock_id"] == v["clock_id"] for k, v in delivered.items()):
        raise ValueError("unexpected common clock in calibration")
    complete = [r for r in confirmed.values() if r["outcome"] == "ok" and int(r["ack_received_ns"]) <= int(r["deadline_ns"])]
    window = [r for r in confirmed.values() if int(r["ack_received_ns"]) < 10000]
    frames = {r["batch_id"]: int(r["framed_bytes"]) for r in sent.values()}
    timeouts = sum(r["outcome"] == "timeout" for r in plans.values())
    errors = len(plans) - len(complete)
    unmatched = len(sent.keys() - delivered.keys())
    drain = len(confirmed) - len(window)
    counts = dict(planned=len(plans), submitted=len(sent), delivered=len(delivered), acknowledged=len(confirmed),
                  unsent=len(plans.keys() - sent.keys()), notDelivered=unmatched, unconfirmed=len(delivered.keys() - confirmed.keys()),
                  duplicates=len(received) - len(delivered), transmissions=len(sent), missing=0, conflicts=0,
                  brokerAcks=sum(r["ack_level"] == "broker" for r in sent.values()), unmatched=unmatched,
                  late=sum(r["outcome"] == "late" for r in confirmed.values()), duringDrain=drain,
                  timeouts=timeouts, errors=errors, reordered=sum(r["out_of_order"] for r in received),
                  payloadBytes=sum(r["payload_bytes"] for r in sent.values()), framedBytes=sum(frames.values()),
                  encodedBytes=sum(int(r["encoded_bytes"]) for r in sent.values()))
    seconds = 10000 / 1e9
    return dict(valid=True, ackLevel="handler", **{key: str(n) for key, n in counts.items()}, lossReason=None,
                unmatchedPercent=unmatched / len(sent) * 100, lossPercent=unmatched / len(sent) * 100,
                errorPercent=100 * errors / len(plans), timeoutPercent=100 * timeouts / len(plans),
                plannedRate=len(plans) / seconds, submittedRate=len(sent) / seconds, usefulRate=len(window) / seconds,
                plannedBytesPerSecond=sum(r["payload_bytes"] for r in plans.values()) / seconds,
                submittedBytesPerSecond=sum(r["payload_bytes"] for r in sent.values()) / seconds,
                usefulBytesPerSecond=sum(r["payload_bytes"] for r in window) / seconds, drainFraction=drain / len(confirmed),
                generatorLag=distribution(int(r["submitted_ns"]) - int(r["scheduled_ns"]) for r in sent.values()),
                rtt=distribution(int(r["ack_received_ns"]) - int(r["submitted_ns"]) for r in complete),
                scheduledRtt=distribution(int(r["ack_received_ns"]) - int(r["scheduled_ns"]) for r in complete),
                processing=distribution(int(r["handled_ns"]) - int(r["received_ns"]) for r in delivered.values()),
                oneWay=distribution([]), oneWayReason="incompatible_clocks")


def indices(seed, size):
    modulus = 2 ** 64
    while True:
        seed = (seed + 11400714819323198485) % modulus
        z = ((seed ^ (seed >> 30)) * 13787848793156543929) % modulus
        z = ((z ^ (z >> 27)) * 10723151780598845931) % modulus
        yield ((z ^ (z >> 31)) >> 32) * size // 2 ** 32


def compare(source):
    pairs = json.loads(source.read_bytes())
    valid = [(p["control"], p["candidate"]) for p in pairs if "reason" not in p]
    delta = [y - x for x, y in valid]
    random = indices(1701, len(delta))
    samples = sorted(statistics.median_low([delta[next(random)] for _ in valid]) for _ in range(100000))

    def bounds(hypotheses):
        rank = 2500 / hypotheses
        return dict(low=str(samples[math.ceil(rank) - 1]), high=str(samples[math.ceil(len(samples) - rank) - 1]))

    return dict(differences=list(map(str, delta)), ratios=[y / x if x else None for x, y in valid],
                missing=[p["reason"] for p in pairs if "reason" in p], median=str(statistics.median_low(delta)),
                interval=bounds(1), adjusted=bounds(2), sufficient=len(valid) >= 10, seed="1701", draws=100000, hypotheses=2)


def verify(want, got, path):
    if isinstance(want, float):
        if type(got) in (float, int) and math.isfinite(got) and abs(got - want) <= 1e-10 + 1e-12 * abs(want):
            return
    elif type(want) is type(got):
        if isinstance(want, dict) and want.keys() == got.keys():
            for key, value in want.items():
                verify(value, got[key], f"{path}/{key}")
            return
        if isinstance(want, list) and len(want) == len(got):
            for i, value in enumerate(want):
                verify(value, got[i], f"{path}/{i}")
            return
        if want == got:
            return
    raise ValueError(f"{path}: expected {want!r}, got {got!r}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixtures", type=Path)
    parser.add_argument("--actual", type=Path)
    args = parser.parse_args()
    for name, result in (("report.json", report(args.fixtures / "events.jsonl")),
                         ("comparison.json", compare(args.fixtures / "pairs.json"))):
        path = (args.actual or args.fixtures) / name
        verify(result, json.loads(path.read_bytes()), path)
        print(f"verified {path}")
