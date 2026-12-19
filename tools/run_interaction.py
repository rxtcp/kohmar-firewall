"""Run an isolated echo self-check from a trusted local build."""

import argparse
import json
import signal
from pathlib import Path
from threading import Event

from interaction.executor import LocalAttempt
from interaction.passport import ROOT


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-dir", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    jar = ROOT / "web/server/build/libs/benchmark-agent.jar"
    cpp = (args.build_dir / "benchmark_agent").resolve()
    if not jar.is_file() or not cpp.is_file():
        parser.error("Build benchmark_agent and agentJar first")
    cancelled = Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: cancelled.set())
    result = LocalAttempt(args.output.resolve(), cpp, jar).execute(cancelled.is_set)
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] == "complete" else 1


if __name__ == "__main__":
    raise SystemExit(main())
