#!/usr/bin/env python3
"""Compare ads_eval score with a repeatable, warm-cache bench series."""

import argparse
import json
import os
import platform
import signal
import statistics
import subprocess
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ads-eval", type=Path, required=True)
    parser.add_argument("--pcap", type=Path, required=True)
    parser.add_argument("--profile", type=Path, required=True)
    parser.add_argument("--capture", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--repeat", type=int, default=5)
    parser.add_argument("--conditions", required=True, help="Record machine load, affinity and storage conditions.")
    args = parser.parse_args()
    if args.repeat < 2:
        parser.error("--repeat must be at least 2")
    args.output.mkdir()

    stopping = False
    child = None

    def request_stop(_signal, _frame):
        nonlocal stopping
        stopping = True
        if child is not None:
            child.terminate()

    signal.signal(signal.SIGTERM, request_stop)

    def run(mode, name):
        nonlocal child
        if stopping:
            parser.exit(1, "Benchmark interrupted\n")
        output = args.output / name
        command = [args.ads_eval.resolve(), mode, "--pcap", args.pcap, "--capture", args.capture,
                   "--profile", args.profile, "--output", output]
        with subprocess.Popen(command) as process:
            child = process
            if stopping:
                child.terminate()
            status = child.wait()
            child = None
        if stopping:
            parser.exit(1, "Benchmark interrupted\n")
        if status != 0:
            parser.exit(1, f"{mode} exited with status {status}\n")
        return json.loads((output / "run.json").read_text())

    control = run("score", "score")
    if control["status"] != "complete":
        parser.exit(1, "Score control did not complete\n")
    trials = []
    for trial in range(1, args.repeat + 1):
        bench = run("bench", f"bench-{trial}")
        if (bench["status"] != "complete" or bench["inputs"] != control["inputs"]
                or bench["counts"] != control["counts"] or bench["score_sha256"] != control["score_sha256"]
                or any(bench["counts"]["losses"].values())):
            parser.exit(1, f"Trial {trial} differs from score or reports losses\n")
        trials.append(bench["benchmark"])
    captures = control["counts"]
    summary = {
        "conditions": args.conditions, "processor": platform.processor(), "logical_cpus": os.cpu_count(),
        "affinity": sorted(os.sched_getaffinity(0)), "cache": "input hashed before every measured loop",
        "trials": args.repeat, "counts": captures, "score_sha256": control["score_sha256"],
        "input": control["inputs"]["pcap"], "revision": control["revision"],
    }
    for key in ("accepted_packets_per_second", "record_packets_per_second", "wall_ns",
                "cpu_seconds", "peak_rss_kib"):
        values = [int(trial[key]) if key == "wall_ns" else trial[key] for trial in trials]
        summary[key] = {"median": statistics.median(values), "min": min(values), "max": max(values)}
    output = json.dumps(summary, indent=2, sort_keys=True)
    if stopping:
        parser.exit(1, "Benchmark interrupted\n")
    (args.output / "series.json").write_text(output + "\n")
    print(output)


if __name__ == "__main__":
    main()
