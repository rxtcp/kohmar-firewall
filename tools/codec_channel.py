"""Measure a matched codec study over directly connected Unix-domain sockets."""

import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import shutil
import socket
import statistics
import subprocess
import tempfile
from uuid import UUID

from check_codecs import FORMATS, compare_all, digest, require, verify
from interaction.codecs import EXECUTABLES


MODES = ("prepared", "inline")
DIRECTIONS = {"cpp_to_java": ("cpp", "java"), "java_to_cpp": ("java", "cpp")}


def store(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def read(path):
    return json.loads(path.read_bytes())


def input_directory(output, attempt):
    require(str(UUID(attempt)) == attempt, "channel attempt identity")
    return output / "inputs" / attempt


def command(role, codec, action, artifacts):
    if role == "cpp":
        return [artifacts["cpp"], codec, action]
    return [artifacts["jdk"], "-Xmx96m", "-XX:ActiveProcessorCount=2", "-XX:-UsePerfData", "-jar",
            artifacts["java"], "codec", codec, action]


def connect(run, source, artifacts, output):
    output.mkdir()
    sender, receiver = DIRECTIONS[run["direction"]]
    settings = {key: run[key] for key in ("mode", "warmup", "count")}
    with tempfile.TemporaryDirectory(prefix="kohmar-codec-channel-") as temporary:
        paths = {side: Path(temporary) / side for side in (sender, receiver)}
        for directory in paths.values():
            directory.mkdir()
            shutil.copyfile(source / "frame.bin", directory / "input.bin")
            shutil.copyfile(source / "source.json", directory / "source.json")
            shutil.copyfile(source / "schema.json", directory / "schema.json")
            store(directory / "channel.json", settings)
        peers = {}
        try:
            with ExitStack() as descriptors:
                send_socket, receive_socket = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
                descriptors.enter_context(send_socket)
                descriptors.enter_context(receive_socket)
                for role, action, endpoint in ((receiver, "channel-receive", receive_socket), (sender, "channel-send", send_socket)):
                    log = descriptors.enter_context((output / (role + ".stderr")).open("wb"))
                    peers[role] = subprocess.Popen(command(role, run["codec"], action, artifacts), cwd=paths[role],
                                                   stdin=endpoint, stdout=endpoint, stderr=log, env={"LANG": "C.UTF-8"})
            for role, peer in peers.items():
                require(peer.wait(timeout=25) == 0, f"channel agent {role}: {output / (role + '.stderr')}")
        finally:
            for peer in peers.values():
                if peer.poll() is None:
                    peer.kill()
                peer.wait()
        for role, directory in paths.items():
            shutil.copyfile(directory / "output.bin", output / (role + ".json"))


def report(output):
    plan = read(output / "plan.json")
    require(plan["profile"] == "codec-exchange-v1" and plan["channel"] == "unix_socketpair", "channel profile")
    index = read(output / "index.json")
    groups = {}
    for position, run in enumerate(plan["runs"], 1):
        sender, receiver = DIRECTIONS[run["direction"]]
        require(run["codec"] in FORMATS and run["mode"] in MODES and run["directory"] == f"run-{position:03}", "channel run")
        directory = output / run["directory"]
        original = input_directory(output, run["attempt_id"])
        frame = (original / "frame.bin").read_bytes()
        require(len(frame) == run["bytes"] and digest(frame) == run["frame_sha256"]
                and digest((original / "source.json").read_bytes()) == run["inputs_sha256"], "channel input bytes")
        reports = {}
        for role in (sender, receiver):
            file = directory / (role + ".json")
            raw = file.read_bytes()
            require(digest(raw) == index[run["directory"]][role], "raw artifact digest")
            reports[role] = json.loads(raw)
        emitted, received = reports[sender], reports[receiver]
        settings = {key: run[key] for key in ("mode", "warmup", "count", "bytes")}
        require(received == settings | {"delivered": run["warmup"] + run["count"]}, "receiver acknowledgments")
        rows = emitted.pop("samples")
        require(emitted == settings and len(rows) == run["count"], "sender samples")
        for position, row in enumerate(rows, run["warmup"] + 1):
            encode, transfer, total = (int(row[key]) for key in ("encode_ns", "transfer_ns", "total_ns"))
            require(row["sequence"] == position and encode >= 0 and transfer >= 0 and encode + transfer == total,
                    "timing boundary")
            require(run["mode"] != "prepared" or encode == 0, "prepared payload timing")
        require(run["mode"] != "inline" or any(int(row["encode_ns"]) > 0 for row in rows), "missing measured encoding")
        key = (run["codec"], run["direction"], run["repeat"])
        group = groups.setdefault(key, {key: run[key] for key in ("codec", "direction", "repeat", "inputs_sha256",
                                                                   "frame_sha256", "bytes")})
        require(run["mode"] not in group and group["inputs_sha256"] == run["inputs_sha256"]
                and group["frame_sha256"] == run["frame_sha256"] and group["bytes"] == run["bytes"], "channel pair identity")
        group[run["mode"]] = {key: statistics.median(int(row[key]) for row in rows)
                              for key in ("encode_ns", "transfer_ns", "total_ns")}
        group[run["mode"]]["delivered"] = len(rows)
    require(all(set(MODES) <= group.keys() for group in groups.values()), "channel pair missing")
    require(len(index) == len(plan["runs"]) and len(groups) * len(MODES) == len(index), "channel coverage")
    repeats = {key[2] for key in groups}
    require(len(repeats) >= 2 and groups.keys() == {(codec, direction, repeat) for codec in FORMATS
                                                   for direction in DIRECTIONS for repeat in repeats}, "channel matrix incomplete")
    return {"profile": plan["profile"], "channel": plan["channel"], "study_id": plan["study_id"],
            "pairs": list(groups.values())}


def run_series(attempts, build, jar, java, output, warmup, count):
    compared = compare_all(attempts)
    require(len({row["study_id"] for row in compared}) == 1 and len({row["corpus"] for row in compared}) == 1
            and len({row["payload_bytes"] for row in compared}) == 1 and len(compared) >= 2, "matched corpus required")
    output.mkdir(parents=True)
    plan = {"profile": "codec-exchange-v1", "channel": "unix_socketpair", "study_id": compared[0]["study_id"], "runs": []}
    artifacts_by_codec = {}
    for directory in attempts:
        trial = verify(directory)
        codec = trial["codec"]
        artifacts = {"cpp": build / EXECUTABLES[codec], "java": jar, "jdk": java}
        passport = read(directory / "before.json")
        require(all(digest(path.read_bytes()) == passport["artifacts"][key] for key, path in artifacts.items()), "channel executable changed")
        artifacts_by_codec[codec] = artifacts
        destination = input_directory(output, trial["attempt_id"])
        destination.mkdir(parents=True)
        for name in ("source.json", "schema.json"):
            shutil.copyfile(directory / name, destination / name)
        shutil.copyfile(directory / "cpp/frame.bin", destination / "frame.bin")
        frame = (destination / "frame.bin").read_bytes()
        modes = MODES if trial["repeat"] % 2 == 0 else MODES[::-1]
        for direction in DIRECTIONS:
            for mode in modes:
                plan["runs"].append(dict(directory=f"run-{len(plan['runs']) + 1:03}", mode=mode, warmup=warmup, count=count,
                                         direction=direction, codec=codec, repeat=trial["repeat"], bytes=len(frame),
                                         attempt_id=trial["attempt_id"], inputs_sha256=trial["inputs_sha256"], frame_sha256=digest(frame),
                                         artifacts=passport["artifacts"], conditions_sha256=compared[0]["conditions_sha256"]))
    store(output / "plan.json", plan)
    index = {}
    for run in plan["runs"]:
        raw = output / run["directory"]
        connect(run, input_directory(output, run["attempt_id"]), artifacts_by_codec[run["codec"]], raw)
        index[run["directory"]] = {role: digest((raw / (role + ".json")).read_bytes()) for role in ("cpp", "java")}
        store(output / "index.json", index)
    store(output / "report.json", report(output))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--verify", action="store_true", help="recompute an existing channel report")
    parser.add_argument("--build", type=Path)
    parser.add_argument("--jar", type=Path, default=Path("web/server/build/libs/benchmark-agent.jar"))
    parser.add_argument("--java", type=Path, default=Path(shutil.which("java") or "java"))
    parser.add_argument("--warmup", type=int, default=20)
    parser.add_argument("--count", type=int, default=100)
    parser.add_argument("attempts", type=Path, nargs="*")
    args = parser.parse_args()
    try:
        if args.verify:
            summary = report(args.output)
            require(summary == read(args.output / "report.json"), "channel report differs")
        else:
            require(args.build is not None and args.attempts and 0 <= args.warmup <= 64 and 1 <= args.count <= 1000, "channel parameters")
            run_series(args.attempts, args.build.resolve(), args.jar.resolve(), args.java.resolve(), args.output, args.warmup, args.count)
            summary = read(args.output / "report.json")
        print(json.dumps(summary, indent=2))
    except (OSError, KeyError, TypeError, IndexError, ValueError, subprocess.TimeoutExpired) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
