"""Allowlisted stand metadata. Never persist command lines, environment dumps or file paths."""

import hashlib
import json
import os
import platform
import re
import shlex
import subprocess
from pathlib import Path

from .peer import JAVA_FLAGS, Failure

ROOT = Path(__file__).resolve().parents[2]


def digest(path):
    hash_value = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            hash_value.update(chunk)
    return hash_value.hexdigest()


def verify_build(proof, **artifacts):
    if proof is None:
        return
    try:
        if any(proof.get(key) != digest(path) for key, path in artifacts.items()):
            raise Failure("build_changed")
    except OSError as missing:
        raise Failure("build_unavailable") from missing


def kafka_runtime_artifacts(runtime):
    files = [runtime / "config/log4j2.yaml", runtime / "config/tools-log4j2.yaml", *sorted((runtime / "libs").glob("*.jar"))]
    return {f"kafka_runtime/{path.name}": path for path in files}


def command(*argv):
    return subprocess.check_output(argv, cwd=ROOT, timeout=5, stderr=subprocess.DEVNULL).decode().strip()


def release():
    path = ROOT / "release.json"
    return json.loads(path.read_bytes()) if path.is_file() else None


def source_digest(names, strict=False):
    checksum = hashlib.sha256()
    for name in sorted(names):
        path = ROOT / name
        if not name or not path.is_file() or path.is_symlink():
            if strict:
                raise Failure("installed_source_missing")
            continue
        checksum.update(name.encode() + b"\0" + digest(path).encode() + b"\n")
    return checksum.hexdigest()


def sources():
    installed = release()
    names = (installed["source_files"] if installed else
             command("git", "ls-files", "-z", "--cached", "--others", "--exclude-standard").split("\0"))
    value = source_digest(names, strict=installed is not None)
    if installed and value != installed["source_sha256"]:
        raise Failure("installed_source_changed")
    return value


def build(path):
    installed = path.parent / "builds.json"
    if installed.is_file():
        entry = json.loads(installed.read_bytes())[path.name]
        if digest(path) != entry["sha256"]:
            raise Failure("installed_artifact_changed")
        return entry["build"]
    commands = json.loads((path.parent / "compile_commands.json").read_bytes())
    unit = {"benchmark_codec": "/benchmark/codec/json.cpp",
            "benchmark_codec_pb": "/benchmark/codec/protobuf.cpp",
            "benchmark_codec_msgpack": "/benchmark/codec/messagepack.cpp",
            "benchmark_codec_cbor": "/benchmark/codec/cbor.cpp",
            "benchmark_codec_flatbuffers": "/benchmark/codec/flatbuffers.cpp",
            "benchmark_codec_capnp": "/benchmark/codec/capnp.cpp",
            "benchmark_codec_binary": "/benchmark/codec/binary.cpp"}.get(path.name, "/benchmark/agent.cpp")
    candidates = [row for row in commands if row["file"].endswith(unit)]
    entry = next((row for row in candidates if f"/{path.name}.dir/" in
                  (row.get("output") or row["command"])), None)
    if entry is None:
        entry = next(iter(candidates))
    tokens = shlex.split(entry["command"])
    flags = [t for t in tokens if re.fullmatch(r"-(?:std=\S+|O[0-3gsz]|Ofast|g|DNDEBUG|f(?:no-)?omit-frame-pointer)", t)]
    return {"compiler": command(tokens[0], "-dumpfullversion", "-dumpversion"),
            "flags": flags, "command_sha256": hashlib.sha256(entry["command"].encode()).hexdigest()}


def libraries(path):
    listing = command("/usr/bin/ldd", str(path))
    resolved = [Path(p).resolve() for p in re.findall(r"=> (/\S+) \(", listing)]
    return {lib.name: digest(lib) for lib in resolved}


def snapshot(run, side):
    issues = []

    def read(field, fetch):
        try:
            return fetch()
        except (OSError, ValueError, StopIteration, KeyError, IndexError, subprocess.SubprocessError, AttributeError,
                Failure) as error:
            issues.append(field + "." + type(error).__name__)
            return None

    def text(path):
        return Path(path).read_text().strip()

    def cgroups():
        base = Path("/sys/fs/cgroup") / text("/proc/self/cgroup").split("::")[-1].lstrip("/")
        return {key: read(key, lambda key=key: text(base / key)) for key in ("cpu.max", "memory.max", "pids.max")}

    def cpu():
        return next(line.split(":", 1)[1].strip() for line in text("/proc/cpuinfo").splitlines()
                    if line.startswith("model name"))

    def vm():
        value = subprocess.run(["systemd-detect-virt"], capture_output=True, timeout=3, text=True)
        return value.stdout.strip() if value.returncode in (0, 1) else "unknown"

    native = read("build", lambda: build(run.cpp)) or {}
    libraries_by_name = read("libraries", lambda: libraries(run.cpp)) or {}
    java_libraries = run.jar.parent / "agent-libs"
    for jar in sorted(java_libraries.glob("*.jar")):
        libraries_by_name[jar.name] = digest(jar)
    installed = read("release", release)
    dirty = installed["dirty"] if installed else read("dirty", lambda: bool(command("git", "status", "--porcelain")))
    revision = installed["revision"] if installed else read("revision", lambda: command("git", "rev-parse", "HEAD"))
    java_root = Path(run.java).resolve().parents[1]
    artifacts = {"cpp": run.cpp, "java": run.jar, "jdk": Path(run.java),
                 "jvm": java_root / "lib/server/libjvm.so"}
    if run.plan.get("adapter") == "T07":
        artifacts["ring"] = run.ring_library
    if run.plan.get("adapter") == "T20":
        rabbit = run.cpp.with_name("rabbit-runtime")
        artifacts["broker"] = rabbit / "rabbitmq/sbin/rabbitmq-server"
        artifacts["broker_vm"] = rabbit / "erlang/erts-15.2.7/bin/beam.smp"
    if run.plan.get("adapter") == "T22":
        artifacts["broker"] = run.cpp.with_name("nats-runtime") / "bin/nats-server"
    if run.plan.get("adapter") == "T21":
        artifacts["broker"] = ROOT / "tools/interaction/kafka.py"
        for name, path in kafka_runtime_artifacts(run.cpp.with_name("kafka-runtime")).items():
            libraries_by_name[name] = read(name, lambda path=path: digest(path))
    if run.plan.get("adapter") == "T10":
        artifacts["broker"] = run.cpp.with_name("mqtt-broker")
    if run.plan.get("adapter") in ("T08", "T09", "T11"):
        artifacts.pop("cpp")
        artifacts["native"] = run.library
    if run.plan.get("adapter") == "T11":
        artifacts["jna"] = run.jna
    jvm_flags = list(JAVA_FLAGS)
    if run.plan.get("adapter") in ("T07", "T08", "T09", "T11", "T13", "T19"):
        jvm_flags.append("--enable-native-access=ALL-UNNAMED")
        bundled = java_libraries / "native"
        if bundled.is_dir():
            jvm_flags.append(f"-Djava.library.path={bundled}")
            for library in sorted(bundled.glob("*.so")):
                libraries_by_name[library.name] = read(library.name, lambda path=library: digest(path))
    if getattr(run, "check_jni", False):
        jvm_flags.append("-Xcheck:jni")
    return {
        "attempt_id": run.attempt_id, "generation": run.generation, "plan": run.plan_hash, "snapshot": side,
        "revision": revision, "source_sha256": read("sources", sources), "dirty": dirty,
        "exact_rebuild": "unavailable_local_changes" if dirty is not False else "revision",
        "artifacts": {role: read(role, lambda path=path: digest(path)) for role, path in artifacts.items()},
        "dependencies": libraries_by_name, "images": [], "compiler": native.get("compiler"),
        "flags": native.get("flags"), "compile_sha256": native.get("command_sha256"),
        "java": read("jdk", lambda: command(run.java, "--version").splitlines()),
        "jvm": jvm_flags, "gc": "Serial", "coordinator": platform.python_version(),
        "qt": read("qt", lambda: next(lib for lib in libraries_by_name if lib.startswith("libQt6Core."))),
        "kernel": platform.release(), "os": read("os", lambda: platform.freedesktop_os_release()["PRETTY_NAME"]),
        "cpu": read("cpu", cpu), "cores": os.cpu_count(), "affinity": sorted(os.sched_getaffinity(0))[:2],
        "memory": os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE"),
        "numa": read("numa", lambda: text("/sys/devices/system/node/online")), "cgroup": read("cgroup", cgroups),
        "virtualization": read("virtualization", vm), "background": {"loadavg": os.getloadavg(),
            "available_kib": read("memory", lambda: int(text("/proc/meminfo").split("MemAvailable:")[1].split()[0]))},
        **({"ipc": {"libc": platform.libc_ver(), "page_bytes": os.sysconf("SC_PAGE_SIZE"),
                    "ring_abi": 1, "native_access": True}} if run.plan.get("adapter") == "T07" else {}),
        "network": {"transport": "tcp", "placement": "two_hosts", "nodes": getattr(run, "nodes", {})}
        if run.plan.get("manifest", {}).get("request", {}).get("placement") == "two_hosts"
        else None if run.cpp.name.startswith("benchmark_codec") or run.plan.get("adapter") in ("T06", "T07", "T08", "T09", "T11", "T12", "T13") else {
            "transport": "udp" if run.plan.get("adapter") == "T19" else "tcp", "interface": "lo", "mtu": read("mtu", lambda: int(text("/sys/class/net/lo/mtu")))},
        "issues": issues,
    }
