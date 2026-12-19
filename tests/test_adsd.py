"""Run the production daemon without a display, web service or module."""

import argparse
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import time


def launch(binary, arguments, working, environment):
    log = working / "adsd.log"
    with log.open("wb") as stream, subprocess.Popen(
        [binary, *arguments], cwd=working, env=environment, stdout=stream, stderr=stream,
    ) as daemon:
        try:
            deadline = time.monotonic() + 15
            while "adsd started with policy database" not in log.read_text(errors="replace"):
                assert daemon.poll() is None, log.read_text(errors="replace")
                assert time.monotonic() < deadline, log.read_text(errors="replace")
                time.sleep(0.03)
            daemon.terminate()
            assert daemon.wait(timeout=10) == 0, log.read_text(errors="replace")
            assert "adsd stopped" in log.read_text(errors="replace")
        finally:
            if daemon.poll() is None:
                daemon.kill()


def check(binary, working):
    env = os.environ | {
        "XDG_DATA_HOME": str(working / "data"),
        "QT_QPA_PLATFORM": "unavailable-for-headless-test",
        "QT_FORCE_STDERR_LOGGING": "1",
        "DISPLAY": "",
        "WAYLAND_DISPLAY": "",
    }
    working.mkdir()
    launch(binary, [], working, env)
    state = working / "data" / "ADS"
    database = state / "db_firewall.sqlite"
    for name in ("ads.settings", "readerd.conf", "flow.samples", "http.samples", database.name):
        assert (state / name).is_file()
    selected = working / "selected database.sqlite"
    with sqlite3.connect(database) as source, sqlite3.connect(selected) as destination:
        source.backup(destination)
        destination.execute("CREATE TABLE install_test (label TEXT)")
        destination.execute("INSERT INTO install_test VALUES ('preserved')")
    launch(binary, ["--database", selected], working, env)
    assert str(selected) in (working / "adsd.log").read_text()
    with sqlite3.connect(selected) as connection:
        assert connection.execute("SELECT label FROM install_test").fetchall() == [("preserved",)]
    absent = working / "absent.sqlite"
    rejected = subprocess.run(
        [binary, "--database", absent], cwd=working, env=env, capture_output=True, timeout=10,
    )
    assert rejected.returncode == 1, rejected.stderr
    assert b"Cannot open saved policy" in rejected.stderr, rejected.stderr
    assert not absent.exists()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("--install", nargs=4, metavar=("CMAKE", "BUILD", "BINDIR", "CONFIG"))
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        binary = args.binary
        if args.install:
            cmake, build, bindir, config = args.install
            prefix = root / "install"
            command = [cmake, "--install", build, "--prefix", str(prefix)]
            if config:
                command.extend(("--config", config))
            subprocess.run(command, check=True)
            binary = prefix / bindir / args.binary.name
        check(binary.resolve(), root / "unrelated")


if __name__ == "__main__":
    main()
