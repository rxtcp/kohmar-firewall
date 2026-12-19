"""Run the actual shell entry points without Docker privileges or a kernel module."""
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import time
import unittest
from xml.etree import ElementTree


ROOT = Path(__file__).resolve().parents[1]
DOCKER = """#!/bin/bash
set -eu
test "$1" = compose
case " $* " in
    *" ps "*)
        if test -f "$LAB_TEST/busy"; then echo external; fi
        if test -f "$LAB_TEST/preparing"; then
            echo preparing >> "$LAB_TEST/events"
            while test -f "$LAB_TEST/preparing"; do sleep 0.05; done
        fi ;;
    *" up "*)
        test "$KOHMAR_WEB_BIND" = 127.0.0.1
        test -s "$KOHMAR_WEB_CREDENTIALS/server.p12"
        test -s "$KOHMAR_WEB_CREDENTIALS/device-ca.pem"
        echo up >> "$LAB_TEST/events"
        if test -f "$LAB_TEST/slow"; then sleep 60; fi
        test ! -f "$LAB_TEST/fail-up" ;;
    *" down"*)
        case " $* " in *" -v "*|*" --volumes "*) exit 42 ;; esac
        echo down >> "$LAB_TEST/events"
        test ! -f "$LAB_TEST/fail-down" ;;
    *) exit 41 ;;
esac
"""
MODINFO = """#!/bin/sh
set -eu
test "$1" = -F
test "$2" = vermagic
test "$3" = "$LAB_TEST/netfilter/ads_netfilter.ko"
cat "$3"
test ! -f "$LAB_TEST/fail-modinfo"
"""
MAKE = """#!/bin/sh
set -eu
test "$1" = -C
test "$2" = "$LAB_TEST/netfilter"
test "$3" = rebuild
echo build >> "$LAB_TEST/events"
test ! -f "$LAB_TEST/fail-build"
if test ! -f "$LAB_TEST/stale-build"; then
    echo "$(uname -r) SMP preempt mod_unload" > "$2/ads_netfilter.ko"
fi
"""
ELEVATE = """#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
root = Path(os.environ["LAB_TEST"])
args = sys.argv[1:]
assert "--stop-on-eof" in args
assert Path(args[args.index("--bin-dir")+1]) == root / "bin dir"
config = json.loads(Path(args[args.index("--device-config")+1]).read_text())
assert config["endpoint"] == "https://127.0.0.1:19443/device/v1/exchange"
assert config["device_id"] == "lab"
with (root / "events").open("a") as log:
    print("device", file=log, flush=True)
    if (root / "denied").exists():
        sys.exit(126)
    assert sys.stdin.read() == ""
    print("unloaded", file=log)
"""


class LabSessionTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory(prefix="kohmar lab ")
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.lab = self.root / "settings"
        self.events = self.root / "events"
        self.bin = self.root / "bin dir"
        self.bin.mkdir()
        self.env = os.environ | {
            "LAB_TEST": str(self.root), "KOHMAR_LAB_DIR": str(self.lab),
            "KOHMAR_WEB_PORT": "19443", "PATH": f"{self.bin}:{os.environ['PATH']}",
        }
        for name in ("KOHMAR_WEB_CREDENTIALS", "KOHMAR_DEVICE_CONFIG"):
            self.env.pop(name, None)
        browser = '#!/bin/sh\nprintf "%s" "$1" > "$LAB_TEST/browser"\n'
        for name, source in {"docker": DOCKER, "sudo": ELEVATE, "pkexec": ELEVATE, "xdg-open": browser,
                             "modinfo": MODINFO, "make": MAKE,
                             "ADS": "exit 1", "adsd": "exit 1", "ads_drvctl": "exit 1"}.items():
            script = self.bin / name
            script.write_text(source)
            script.chmod(0o700)
        for name in ("start.sh", "stop.sh"):
            shutil.copy(ROOT / name, self.root)
        (self.root / "tools").mkdir()
        for name in ("lab_session.py", "project_lifecycle.py", "firewall_standby.py", "lab_credentials.py"):
            shutil.copy(ROOT / "tools" / name, self.root / "tools")
        (self.root / "web").symlink_to(ROOT / "web")
        (self.root / "netfilter").mkdir()
        self.module = self.root / "netfilter/ads_netfilter.ko"
        self.module.write_text(f"{os.uname().release} SMP preempt mod_unload\n")

    def command(self, action, mode="lab"):
        args = [self.root / f"{action}.sh", mode]
        if mode == "lab" and action == "start":
            args.extend(["--bin-dir", ".", "--open-browser", "--polkit"])
        return args

    def execute(self, action, mode="lab", timeout=15):
        return subprocess.run(self.command(action, mode), env=self.env, cwd=self.bin, text=True,
                              capture_output=True, timeout=timeout)

    def history(self):
        return self.events.read_text().splitlines() if self.events.exists() else []

    def launch(self, mode="lab", wait_for="device"):
        process = subprocess.Popen(self.command("start", mode), env=self.env, cwd=self.bin,
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

        def finish():
            if process.poll() is None:
                process.terminate()
            process.communicate(timeout=10)
        self.addCleanup(finish)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if process.poll() is not None:
                self.fail(process.communicate()[0])
            if wait_for in self.history():
                return process
            time.sleep(0.05)
        self.fail(self.history())

    def test_clion_builds_the_device_in_the_selected_profile_and_uses_the_scripts(self):
        def config(name):
            path = ROOT / ".run" / f"{name}.run.xml"
            self.assertTrue(path.is_file())
            return ElementTree.parse(path).find("configuration")
        run = config("Kohmar Firewall")
        self.assertEqual(run.get("TARGET_NAME"), "kohmar_session")
        self.assertEqual(run.get("ELEVATE"), "false")
        self.assertIn("$CMakeCurrentLocalGenerationDir$", run.get("WORKING_DIR"))
        self.assertIn('start.sh" lab --bin-dir .', run.get("PROGRAM_PARAMS"))
        self.assertIn("--polkit", run.get("PROGRAM_PARAMS"))
        self.assertIn("--open-browser", run.get("PROGRAM_PARAMS"))
        self.assertIn('stop.sh" lab', config("Kohmar Firewall Stop").get("PROGRAM_PARAMS"))

    def test_signal_and_explicit_stop_wait_for_device_before_compose_and_keep_secrets(self):
        for number in range(2):
            process = self.launch()
            self.assertEqual((self.root / "browser").read_text(), "https://127.0.0.1:19443")
            credentials = self.lab / "credentials"
            self.assertFalse((credentials / "operator-password").exists())
            password = (credentials / "postgres-password").read_text().strip()
            self.assertGreaterEqual(len(password), 20)
            self.assertEqual(credentials.stat().st_mode & 0o777, 0o700)
            self.assertEqual((credentials / "device.key").stat().st_mode & 0o777, 0o600)
            if number == 0:
                first = password
                duplicate = self.execute("start")
                self.assertNotEqual(duplicate.returncode, 0)
                process.send_signal(signal.SIGTERM)
            else:
                self.assertEqual(first, password)
                self.assertEqual(self.execute("stop").returncode, 0)
            output = process.communicate(timeout=8)[0]
            self.assertEqual(process.returncode, 0, output)
            self.assertNotIn(password, output)
            self.assertNotIn("Login:", output)
            self.assertNotIn("Password file:", output)
            self.assertIn("https://127.0.0.1:19443", output)
            self.assertEqual(self.execute("stop").returncode, 0)
            self.assertEqual(self.history(), ["up", "device", "unloaded", "down"])
            self.events.unlink()

    def test_web_stop_never_stops_a_combined_lab(self):
        process = self.launch()
        self.assertNotEqual(self.execute("stop", "web").returncode, 0)
        time.sleep(0.4)
        self.assertIsNone(process.poll())
        self.assertEqual(self.history(), ["up", "device"])
        self.assertEqual(self.execute("stop").returncode, 0)
        self.assertEqual(process.wait(timeout=8), 0)

    def test_web_stop_during_lab_preparation_leaves_the_launch_alone(self):
        preparing = self.root / "preparing"
        preparing.touch()
        try:
            process = self.launch(wait_for="preparing")
            self.assertNotEqual(self.execute("stop", "web", timeout=3).returncode, 0)
            self.assertIsNone(process.poll())
        finally:
            preparing.unlink()
        self.assertEqual(self.execute("stop").returncode, 0)
        self.assertEqual(process.wait(timeout=8), 0)

    def test_failure_does_not_take_over_existing_services_and_rolls_back_own_start(self):
        for flag, events in (("busy", []), ("fail-up", ["up", "down"]), ("denied", ["up", "device", "down"])):
            with self.subTest(flag=flag):
                (self.root / flag).touch()
                result = self.execute("start")
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.history(), events, result.stderr)
                (self.root / flag).unlink()
                self.events.unlink(missing_ok=True)

    def test_stop_during_compose_start_does_not_load_module(self):
        (self.root / "slow").touch()
        process = self.launch(wait_for="up")
        process.send_signal(signal.SIGINT)
        self.assertEqual(process.wait(timeout=8), 0)
        self.assertEqual(self.history(), ["up", "down"])

    def test_missing_stale_or_unreadable_module_is_built_before_services(self):
        for vermagic in (None, f"{os.uname().release}-old SMP", ""):
            with self.subTest(vermagic=vermagic):
                if vermagic is None:
                    self.module.unlink()
                else:
                    self.module.write_text(vermagic)
                process = self.launch()
                self.assertEqual(self.execute("stop").returncode, 0)
                self.assertEqual(process.wait(timeout=8), 0)
                self.assertEqual(self.history(), ["build", "up", "device", "unloaded", "down"])
                self.events.unlink()

    def test_failed_or_still_incompatible_build_stops_before_compose(self):
        self.module.write_text("old-release SMP")
        (self.root / "denied").touch()
        for flag in ("fail-build", "stale-build"):
            with self.subTest(flag=flag):
                (self.root / flag).touch()
                result = self.execute("start")
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.history(), ["build"])
                self.assertIn(os.uname().release, result.stderr)
                if flag == "stale-build":
                    self.assertIn("old-release", result.stderr)
                (self.root / flag).unlink()
                self.events.unlink()

    def test_failed_modinfo_cannot_confirm_compatibility_even_with_matching_output(self):
        (self.root / "fail-modinfo").touch()
        (self.root / "denied").touch()
        result = self.execute("start")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("vermagic", result.stderr)
        self.assertEqual(self.history(), ["build"])

    def test_web_only_can_retry_cleanup_without_starting_the_device(self):
        self.module.unlink()
        process = self.launch("web", "up")
        (self.root / "fail-down").touch()
        process.terminate()
        self.assertNotEqual(process.wait(timeout=8), 0)
        (self.root / "fail-down").unlink()
        self.assertEqual(self.execute("stop", "web").returncode, 0)
        self.assertEqual(self.history(), ["up", "down", "down"])


if __name__ == "__main__":
    unittest.main()
