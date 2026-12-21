"""Exercise the headless launch and automatic reaction inside the disposable VM."""

import argparse
import errno
import json
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

from test_netfilter_stand import (
    GET_DYNAMIC_RULES, GET_FIREWALL_STATE, GET_SAVED_RULES, NetfilterStandTest, write_policy_database,
)


def wait_for(predicate, seconds=15):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.02)
    raise AssertionError("Expected condition was not observed on the VM")


def wait_for_start(run, log):
    def started():
        output = log.read_text()
        assert run.poll() is None, f"Launcher exited with {run.returncode}\n{output}"
        return "adsd started with policy database" in output

    try:
        wait_for(started, seconds=45)
    except AssertionError as error:
        raise AssertionError(f"adsd did not start\n{log.read_text()}") from error


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", required=True, type=Path)
    parser.add_argument("--module-dir", required=True, type=Path)
    parser.add_argument("--launcher", required=True, type=Path)
    parser.add_argument("--device-config", type=Path, help="TLS config for an optional browser check")
    parser.add_argument("--hold-seconds", type=int, default=0, choices=range(121), metavar="0..120")
    parser.add_argument("--ports", type=int, nargs=2, metavar=("TEST", "CONTROL"), default=(0, 0),
                        help="Fixed guest UDP ports for controlled repeats")
    args = parser.parse_args()
    if any(not 0 <= port <= 65535 for port in args.ports) or args.ports[0] == args.ports[1] != 0:
        parser.error("The test and control ports must be different unless both are automatic")
    module = Path("/sys/module/ads_netfilter")
    if os.geteuid() != 0 or module.exists():
        raise RuntimeError("Run as root in a disposable guest with ads_netfilter unloaded")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        data = root / "data" / "ADS"
        data.mkdir(parents=True)
        (data / "ads.settings").write_text(
            "flow_anomaly_limit=0\nflow_generate_rules=true\nflow_packs_max_count=20\n"
        )
        (data / "readerd.conf").write_text("buffer_delay=5\nlogging=off\n")
        environment = os.environ | {"XDG_DATA_HOME": str(data.parent), "QT_FORCE_STDERR_LOGGING": "1"}
        environment.pop("KOHMAR_DEVICE_CONFIG", None)
        if args.device_config:
            environment["KOHMAR_DEVICE_CONFIG"] = str(args.device_config.resolve())
        database = root / "policy.sqlite"
        with (
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as blocked,
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver,
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender,
        ):
            blocked.bind(("127.0.0.1", args.ports[0]))
            receiver.bind(("127.0.0.1", args.ports[1]))
            write_policy_database(database, blocked.getsockname()[1])
            (root / "module.conf").write_text(
                f"path_to_ads_drv={args.module_dir.resolve()}\n"
                f"policy_loader={args.bin_dir.resolve() / 'ADS'}\npolicy_database={database}\n"
                "iface=lo\ntarget=local_out\nsniffer=on\ndrop_packets=on\n"
                "sniffer_memory_map_size=65536\nlogging=off\n"
            )
            launcher = [sys.executable, "-I", args.launcher.resolve()]
            start = launcher + ["start", "--bin-dir", args.bin_dir.resolve(), "--lab-config-dir", root]
            log = root / "adsd.log"
            with log.open("wb") as stream, subprocess.Popen(start, env=environment, stdout=stream, stderr=stream) as run:
                try:
                    wait_for_start(run, log)
                    assert str(database) in log.read_text()
                    retry = subprocess.run(start, env=environment, capture_output=True, timeout=5)
                    assert retry.returncode != 0 and b"already" in retry.stderr, retry.stderr
                    fixture = NetfilterStandTest()
                    with fixture.policy_client() as link:
                        state = struct.unpack("=IIIII", fixture.request(link, GET_FIREWALL_STATE))
                        assert state[:3] == (1, 1, 1), state
                        assert any(row[5] == blocked.getsockname()[1]
                                   for row in fixture.list_rules(link, GET_SAVED_RULES))
                        receiver.settimeout(0.4)
                        sent_at = time.monotonic_ns()
                        for _ in range(20):
                            sent_at = time.monotonic_ns()
                            sender.sendto(b"fixture", receiver.getsockname())
                            receiver.recvfrom(1024)
                            time.sleep(0.04)
                        rule = wait_for(lambda: fixture.list_rules(link, GET_DYNAMIC_RULES, counters=True))[0]
                        latency = time.monotonic_ns() - sent_at
                        assert rule[0] < 0 and rule[7] == 0, rule
                        try:
                            sender.sendto(b"fixture", receiver.getsockname())
                        except PermissionError as dropped:
                            # A local output hook can report its drop directly to sendto().
                            assert dropped.errno == errno.EPERM
                        else:
                            try:
                                receiver.recvfrom(1024)
                            except TimeoutError:
                                pass
                            else:
                                raise AssertionError("UDP datagram matched by automatic rule reached the receiver")
                        current = fixture.list_rules(link, GET_DYNAMIC_RULES, counters=True)
                        assert any(row[0] == rule[0] and row[-1] > rule[-1] for row in current), current
                        print(json.dumps({"automatic_rule_id": rule[0], "blocked": True, "page_bytes": os.sysconf("SC_PAGE_SIZE"),
                                          "ports": [blocked.getsockname()[1], receiver.getsockname()[1]],
                                          "initial_deliveries": 20,
                                          "last_send_to_rule_readback_ns": latency}), flush=True)
                        if args.hold_seconds:
                            time.sleep(args.hold_seconds)
                finally:
                    if run.poll() is None:
                        run.send_signal(signal.SIGTERM)
                        assert run.wait(timeout=30) == 0, log.read_text()
                    print(log.read_text(), flush=True)
            assert "adsd stopped" in log.read_text()
            assert not module.exists()


if __name__ == "__main__":
    main()
