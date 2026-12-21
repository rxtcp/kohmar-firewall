"""Reproduce controlled transport comparisons on the operator's stand."""

import argparse
import json
from pathlib import Path

from check_transport import compare_mqtt_qos, format_pairs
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
    if protocol == "uds-formats":
        if placement != "same_host":
            raise ValueError("UDS formats require same_host")
        pair = ("T06", "T12")
    if protocol == "grpc-paths":
        if placement != "same_host":
            raise ValueError("gRPC path comparison requires same_host")
        pair = ("T05", "T13")
    if protocol == "long-poll":
        pair = ("T01", "T14")
    if protocol == "sse-rest":
        pair = ("T14", "T15")
    if protocol == "tcp-frames":
        pair = ("T04", "T16")
    if protocol == "mqtt" and placement != "same_host":
        raise ValueError("the MQTT broker requires same_host")
    variants = (tuple(dict(adapter="T10", qos=qos) for qos in range(3)) if protocol == "mqtt"
                else tuple(dict(adapter=adapter) for adapter in pair))
    if protocol == "grpc-unary":
        variants = (dict(adapter="T05"), dict(adapter="T17", profile="unary-reuse"), dict(adapter="T17", profile="unary-cold"))
    for repeat, order in enumerate((variants, variants[::-1])):
        for direction in ("cpp_to_java", "java_to_cpp"):
            for variant in order:
                alerts = direction == "cpp_to_java"
                seconds = 4 if protocol == "mqtt" else 10 if alerts else 4
                rate = 4 if protocol == "mqtt" else 10 if alerts else 1
                period = 100 if protocol == "long-poll" and not alerts else 500
                options = variant.copy()
                profile = options.pop("profile", "controlled")
                attempts.append(PollAttempt(output, build / "benchmark_agent",
                                            ROOT / "web/server/build/libs/benchmark-agent.jar",
                                            profile, period, rate=rate, seconds=seconds,
                                            direction=direction, repeat=repeat, placement=placement,
                                            warmup=2, drain=3, cooldown=1, **options))
    store(output, "order.json", [dict(attempt=a.attempt_id, execution=a.plan_hash, adapter=a.plan["adapter"],
                                      profile=a.plan["manifest"]["request"]["variants"][0]["profile"])
                                 for a in attempts])
    for attempt in attempts:
        result = attempt.execute()
        if result["status"] != "complete" or not result["clean"]:
            raise RuntimeError(attempt.attempt_id + " " + result["reason"])
    paths = [attempt.path for attempt in attempts]
    report = compare_mqtt_qos(paths) if protocol == "mqtt" else format_pairs(
        paths, transports=protocol == "transports", local_ipc=protocol in ("local-ipc", "ipc-with-ring"),
        uds_formats=protocol == "uds-formats", grpc_paths=protocol == "grpc-paths", long_poll=protocol == "long-poll",
        sse_rest=protocol == "sse-rest", tcp_frames=protocol == "tcp-frames", grpc_calls=protocol == "grpc-unary")
    store(output, "comparison.json", report)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--placement", choices=("same_host", "two_hosts"), default="same_host")
    parser.add_argument("--protocol", choices=("https", "wss", "transports", "local-ipc", "ipc-with-ring", "uds-formats",
                                               "grpc-paths", "grpc-unary", "long-poll", "sse-rest", "tcp-frames", "mqtt"), default="https")
    args = parser.parse_args()
    main(args.build.resolve(), args.output.resolve(), args.placement, args.protocol)
