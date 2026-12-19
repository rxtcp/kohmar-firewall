"""Run isolated echo or T01 agents from a trusted local build."""

import argparse
import json
import signal
from pathlib import Path
from threading import Event

from interaction.executor import LocalAttempt
from interaction.passport import ROOT
from interaction.t01 import PollAttempt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-dir", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--profile", choices=["echo", "poll-v1", "controlled"], default="echo")
    parser.add_argument("--period-ms", type=int, choices=[100, 500, 2000], default=2000)
    parser.add_argument("--repeat", type=int, choices=[0, 1], default=0)
    parser.add_argument("--command", action="store_true")
    args = parser.parse_args()
    jar = ROOT / "web/server/build/libs/benchmark-agent.jar"
    cpp = (args.build_dir / "benchmark_agent").resolve()
    if not jar.is_file() or not cpp.is_file():
        parser.error("Build benchmark_agent and agentJar first")
    cancelled = Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: cancelled.set())
    if args.profile != "controlled" and args.period_ms != 2000:
        parser.error("Only controlled accepts another polling period")
    if args.profile == "echo":
        if args.command or args.repeat:
            parser.error("Echo has no commands or repeated input")
        run = LocalAttempt(args.output.resolve(), cpp, jar)
    else:
        run = PollAttempt(args.output.resolve(), cpp, jar, args.profile, args.period_ms,
                          repeat=args.repeat, command=args.command)
    result = run.execute(cancelled.is_set)
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] == "complete" else 1


if __name__ == "__main__":
    raise SystemExit(main())
