"""Reproduce the paired HTTPS or WSS controls on the local operator's stand."""

import argparse
import json
from pathlib import Path

from check_transport import format_pairs
from interaction.executor import store
from interaction.passport import ROOT
from interaction.t01 import PollAttempt


def main(build, output, placement, protocol):
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    attempts = []
    pair = ("T03", "T04") if protocol == "wss" else ("T01", "T02")
    if protocol == "transports":
        pair = ("T02", "T04", "T05")
    if protocol in ("local-ipc", "ipc-with-ring"):
        if placement != "same_host":
            raise ValueError("local IPC requires same_host")
        pair = ("T04", "T06", "T07") if protocol == "ipc-with-ring" else ("T04", "T06")
    for repeat, order in enumerate((pair, pair[::-1])):
        for direction in ("cpp_to_java", "java_to_cpp"):
            for adapter in order:
                alerts = direction == "cpp_to_java"
                attempts.append(PollAttempt(output, build / "benchmark_agent",
                                            ROOT / "web/server/build/libs/benchmark-agent.jar",
                                            "controlled", 500, rate=10 if alerts else 1, seconds=10 if alerts else 4,
                                            direction=direction, repeat=repeat, adapter=adapter, placement=placement,
                                            warmup=2, drain=3, cooldown=1))
    store(output, "order.json", [dict(attempt=a.attempt_id, execution=a.plan_hash, adapter=a.plan["adapter"])
                                 for a in attempts])
    for attempt in attempts:
        result = attempt.execute()
        if result["status"] != "complete" or not result["clean"]:
            raise RuntimeError(attempt.attempt_id + " " + result["reason"])
    report = format_pairs([attempt.path for attempt in attempts], transports=protocol == "transports", local_ipc=protocol in ("local-ipc", "ipc-with-ring"))
    store(output, "comparison.json", report)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--placement", choices=("same_host", "two_hosts"), default="same_host")
    parser.add_argument("--protocol", choices=("https", "wss", "transports", "local-ipc", "ipc-with-ring"), default="https")
    args = parser.parse_args()
    main(args.build.resolve(), args.output.resolve(), args.placement, args.protocol)
