"""Run matched JNI, FFM and optional JNA attempts against one native library."""

import argparse
import json
from pathlib import Path
import shutil
import tempfile

from check_native import PROTOCOLS, pairs
from interaction.executor import store
from interaction.native import NativeAttempt
from interaction.passport import ROOT
from interaction.t01 import CONTRACT, read, study_tool


def main(build, output, jna=False):
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    jar = ROOT / "web/server/build/libs/benchmark-agent.jar"
    java = shutil.which("java")
    if not java:
        raise RuntimeError("java")
    attempts = []
    order = ("T08", "T09", "T11") if jna else ("T08", "T09")
    for repeat, adapters in enumerate((order, order[::-1])):
        for adapter in adapters:
            with tempfile.TemporaryDirectory(dir=output) as work:
                directory = Path(work)
                request = read(CONTRACT, "request.json")
                request.update(placement="in_process", variants=[dict(adapter=adapter, codec="bytes", profile="local")])
                request["workload"].update(direction="java_native", corpus="bytes", rate_per_second=[100])
                request["timing"].update(warmup_s=2, measure_s=1, drain_s=2, cooldown_s=0)
                settings = read(CONTRACT, "profile.json")
                settings["transport"].update(protocol=PROTOCOLS[adapter], client="java", method="call",
                                            security="agent_process", ack="local", native_abi=1, poll_ms=0, batch_limit=4,
                                            initial_poll="none", missed_tick="none")
                del settings["transport"]["certificate_profile"]
                shutil.copy(CONTRACT / "schema.json", directory)
                store(directory, "request.json", request)
                store(directory, "profile.json", settings)
                study_tool(java, jar, directory, "prepare")
                manifest = read(directory, "manifest.json")
            attempts.append(NativeAttempt(output, build / "benchmark_agent", jar, manifest, repeat, 1))
    store(output, "order.json", [dict(attempt=a.attempt_id, adapter=a.plan["adapter"], plan=a.plan_hash) for a in attempts])
    for attempt in attempts:
        result = attempt.execute()
        if result["status"] != "complete":
            raise RuntimeError(attempt.attempt_id + " " + result["reason"])
    report = pairs([a.path for a in attempts])
    store(output, "comparison.json", report)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--jna", action="store_true", help="Include T11 in both matched repetitions")
    args = parser.parse_args()
    main(args.build.resolve(), args.output.resolve(), args.jna)
