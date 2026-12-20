"""Install or stop the operator's two isolated local-test nodes. Never invoked by the web process."""

import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import time

from interaction.nodes import probe
from interaction.passport import ROOT
from interaction.peer import Failure

IMAGE = "python@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534"
NETWORK = "kohmar-interaction-private"
JAR = ROOT / "web/server/build/libs/benchmark-agent.jar"


def docker(*args):
    subprocess.run(["docker", *args], check=True, timeout=90)


def runtime(build, plugin):
    native = build / "nodes/runtime"
    native.mkdir(exist_ok=True)
    (native / "tls").mkdir(exist_ok=True)
    shutil.copy(plugin, native / "tls")
    shutil.copy(build / "benchmark_agent", native)
    artifacts = [build / "benchmark_agent", plugin]
    if (build / "benchmark_agent_pb").is_file():
        artifacts.append(build / "benchmark_agent_pb")
        shutil.copy(build / "benchmark_agent_pb", native)
    else:
        (native / "benchmark_agent_pb").unlink(missing_ok=True)
    grpc = build / "benchmark_agent_grpc"
    if grpc.is_file():
        artifacts.append(grpc)
        shutil.copy(grpc, native)
    else:
        (native / grpc.name).unlink(missing_ok=True)
    for artifact in artifacts:
        listing = subprocess.check_output(["ldd", artifact], text=True)
        for link in re.findall(r"=> (/\S+) \(", listing):
            if Path(link).name not in ("libc.so.6", "libm.so.6", "libpthread.so.0"):
                shutil.copy(link, native)
    return native


def start(build, plugin):
    nodes = build / "nodes"
    nodes.mkdir(mode=0o700, exist_ok=True)
    native = runtime(build, plugin)
    docker("network", "create", "--internal", NETWORK)
    for role in ("java", "cpp"):
        control = nodes / role
        control.mkdir(mode=0o700, exist_ok=True)
        jdk = Path(shutil.which("java")).resolve().parents[1]
        volumes = (["-v", f"{JAR}:/agent/{JAR.name}:ro", "-v", f"{JAR.parent}/agent-libs:/agent/agent-libs:ro",
                    "-v", f"{jdk}:/jdk:ro"] if role == "java" else
                   ["-v", f"{native}:/agent:ro", "-e", "LD_LIBRARY_PATH=/agent", "-e", "QT_PLUGIN_PATH=/agent"])
        docker("run", "-d", "--name", "kohmar-" + role, "--network", NETWORK, "--read-only", "--cap-drop=ALL",
               "--security-opt=no-new-privileges", "--user", f"{os.getuid()}:{os.getgid()}",
               "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=256m,mode=1777", "--memory=512m", "--pids-limit=64",
               "--cpus=2", "-e", "MALLOC_ARENA_MAX=2", "-v", f"{control}:/control", *volumes,
               "-v", f"{ROOT}/tools/interaction_node.py:/worker.py:ro",
               "-v", f"{ROOT}/tools/interaction:/interaction:ro", IMAGE, "python", "-B", "/worker.py", role)
    for _ in range(50):
        try:
            print(probe(build / "benchmark_agent", JAR))
            return
        except (OSError, Failure):
            time.sleep(0.1)
    raise Failure("node_start")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["start", "stop"])
    parser.add_argument("--build", type=Path)
    parser.add_argument("--plugin", type=Path)
    args = parser.parse_args()
    if args.action == "start":
        if not args.build or not args.plugin:
            parser.error("--build and --plugin required")
        start(args.build.resolve(), args.plugin.resolve())
    else:
        docker("stop", "--timeout=3", "kohmar-cpp", "kohmar-java")
        docker("rm", "kohmar-cpp", "kohmar-java")
        docker("network", "rm", NETWORK)
