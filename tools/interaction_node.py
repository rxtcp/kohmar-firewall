"""Operator-started worker, one fixed role and one agent at a time. No network control listener."""

import hashlib
import json
import os
import platform
import re
import select
import signal
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

from interaction.nodes import authenticate, inputs, receive, send
from interaction.peer import Failure, JAVA_FLAGS, group, resources


def passport(role, binary):
    base = hashlib.sha256(binary.read_bytes()).hexdigest()
    agents = dict.fromkeys(("T01", "T03", "T14", "T15"), base)
    alternate = Path("/agent/benchmark_agent_pb")
    if role == "cpp" and alternate.is_file():
        agents["T02"] = hashlib.sha256(alternate.read_bytes()).hexdigest()
    if role == "java" and Path("/agent/agent-libs/protobuf-java.jar").is_file():
        agents["T02"] = agents["T01"]
    if "T02" in agents:
        agents["T04"] = agents["T16"] = agents["T02"]
    grpc = Path("/agent/benchmark_agent_grpc")
    if role == "cpp" and grpc.is_file():
        agents["T05"] = agents["T17"] = hashlib.sha256(grpc.read_bytes()).hexdigest()
    if role == "java" and next(Path("/agent/agent-libs").glob("grpc-stub-*.jar"), None):
        agents["T05"] = agents["T17"] = agents["T01"]
    return dict(role=role, stand="local-test", version=1, agents=agents,
                ip=socket.gethostbyname(socket.gethostname()), network=os.readlink("/proc/self/ns/net"),
                host=socket.gethostname(), kernel=platform.release(), cpu=sorted(os.sched_getaffinity(0)),
                mtu=int(Path("/sys/class/net/eth0/mtu").read_text()), clock=time.get_clock_info("monotonic").resolution,
                limits=dict(processes=4, rss_mib=256, disk_mib=256, files=64))


def execute(channel, job, directory, role, binary, receipt):
    identity = job["identity"]
    lease = job["lease"]
    if (not re.fullmatch(r"[a-f0-9-]{36} [1-9]\d{0,8} [a-f0-9]{64}", " ".join(identity))
            or len(identity) != 3 or not 1 <= lease <= 120
            or job["server"] != socket.gethostbyname("kohmar-java")):
        raise Failure("node_identity")
    for name in inputs(role):
        (directory / name).write_bytes(receive(channel, 4194304))
    raw = (directory / "plan.json").read_bytes()
    plan = json.loads(raw)
    if (hashlib.sha256(raw).hexdigest() != identity[2] or plan["lease_s"] != lease
            or plan["manifest"]["request"]["placement"] != "two_hosts"
            or plan["manifest"]["runs"][plan["repeat"]]["attempt_id"] != identity[0]):
        raise Failure("node_plan")
    (directory / "node.ip").write_text(job["server"])
    adapter = plan["manifest"]["request"]["variants"][0]["adapter"]
    if adapter not in job["node"]["agents"] or adapter != plan["adapter"]:
        raise Failure("node_adapter")
    native = Path("/agent/benchmark_agent_pb") if adapter in ("T02", "T04", "T16") else binary
    if adapter in ("T05", "T17"):
        native = Path("/agent/benchmark_agent_grpc")
    command = [str(native)] if role == "cpp" else ["/jdk/bin/java", *JAVA_FLAGS, "-jar", str(binary)]
    command = ["/usr/bin/prlimit", "--as=1073741824", "--core=0", "--nofile=64", f"--cpu={lease}",
               "--fsize=268435456", "--", *command, *identity, str(lease)]
    channel.settimeout(None)
    started = time.monotonic()
    peaks = {}
    env = {"LANG": "C", "MALLOC_ARENA_MAX": "2", "PATH": "/usr/bin:/bin"}
    if role == "cpp":
        env.update(QT_PLUGIN_PATH="/agent", LD_LIBRARY_PATH="/agent")
    with subprocess.Popen(command, cwd=directory, env=env, stdin=channel, stdout=subprocess.PIPE,
                          start_new_session=True, bufsize=0) as child:
        try:
            receipt["pid"] = child.pid
            send(channel, str(child.pid).encode())
            # Keep control replies ordered with respect to the final cleanup receipt.
            while child.poll() is None:
                if select.select([child.stdout], [], [], 0.1)[0]:
                    data = child.stdout.read(2048)
                    if data:
                        channel.sendall(data)
                if time.monotonic() - started > lease:
                    raise Failure("node_lease")
                if child.poll() is not None:
                    break
                sample = resources([child], directory)
                details = sample.pop("groups")
                if str(child.pid) in details:
                    peaks["cpu_ns"] = details[str(child.pid)]["cpu_ns"]
                for key, value in sample.items():
                    peaks[key] = max(peaks.get(key, 0), value)
                if sample["rss"] > 256 << 20 or sample["processes"] > 4:
                    raise Failure("node_quota")
            channel.sendall(child.stdout.read())
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()
    return dict(identity="1 " + " ".join(identity) + " ", exit=child.returncode,
                clean=not group(child.pid), pid=child.pid, peaks=peaks, after=passport(role, binary))


def serve(channel, role, binary, seen):
    authenticate(channel)
    channel.settimeout(5)
    node = passport(role, binary)
    send(channel, json.dumps(node).encode())
    raw = receive(channel, 4096)
    if not raw:
        return
    job = json.loads(raw)
    key = job["identity"][0]
    if job.get("action") == "reconcile":
        receipt = seen.get(key, {})
        if receipt.get("identity") != job["identity"] or not receipt.get("clean"):
            raise Failure("node_unconfirmed")
        send(channel, json.dumps(receipt).encode())
        return
    if job["node"] != node or key in seen:
        raise Failure("node_replay")
    receipt = {"identity": job["identity"]}
    seen[key] = receipt
    with tempfile.TemporaryDirectory() as work:
        directory = Path(work)
        try:
            trailer = execute(channel, job, directory, role, binary, receipt)
            for name in inputs(role):
                (directory / name).unlink()
            channel.settimeout(5)
            send(channel, json.dumps(trailer).encode())
            for path in directory.iterdir():
                if path.name != "node.ip" and path.is_file() and not path.is_symlink():
                    send(channel, path.name.encode())
                    send(channel, path.read_bytes())
            send(channel, b"")
        finally:
            # A lost coordinator may have missed the trailer. Retain only the cleanup receipt.
            if "pid" in receipt and not group(receipt["pid"]):
                for name in inputs(role):
                    (directory / name).unlink(missing_ok=True)
                receipt["clean"] = True


def main(role):
    os.umask(0o077)
    os.sched_setaffinity(0, sorted(os.sched_getaffinity(0))[:2])
    binary = Path("/agent/benchmark_agent" if role == "cpp" else "/agent/benchmark-agent.jar")
    path = Path("/control/control")
    path.unlink(missing_ok=True)
    seen = {}
    with socket.socket(socket.AF_UNIX) as listener, ExitStack() as cleanup:
        listener.bind(str(path))
        cleanup.callback(path.unlink, missing_ok=True)
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
        listener.listen(2)
        while True:
            channel, _ = listener.accept()
            with channel:
                try:
                    serve(channel, role, binary, seen)
                except (Failure, OSError, ValueError, KeyError, TypeError, IndexError) as error:
                    print(type(error).__name__, file=sys.stderr, flush=True)


if __name__ == "__main__":
    main(sys.argv[1])
