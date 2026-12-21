import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import call, patch
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import firewall_standby as standby
import project_lifecycle

ROOT = Path(__file__).resolve().parents[1]
RUN_LIFECYCLE = """
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import project_lifecycle
root = Path(sys.argv[2])
project_lifecycle.ROOT = root
project_lifecycle.RUNTIME_DIRECTORY = root / 'run'
project_lifecycle.KERNEL_MODULE = root / 'module'
raise SystemExit(project_lifecycle.run(project_lifecycle.parse_args(sys.argv[3:])))
"""

CONTROLLER = """#!/bin/sh
set -eu
if [ "$1" = policy-database ]; then
    if [ -f "$FIXTURE/configured-database" ]; then
        cat "$FIXTURE/configured-database"
    fi
    exit 0
fi
echo "driver $*" >> "$EVENTS"
case "$1" in
    start|start-monitor)
        test ! -f "$FIXTURE/fail-start"
        touch "$FIXTURE/module"
        ;;
    stop)
        test ! -f "$FIXTURE/fail-stop"
        rm "$FIXTURE/module"
        ;;
esac
"""

ADS = """#!/usr/bin/env python3
import os
from pathlib import Path
import signal
import sys

def event(message):
    with open(os.environ["EVENTS"], "a") as log:
        print(message, file=log)

def quit_ads(*_):
    event("adsd exited")
    sys.exit(0)

signal.signal(signal.SIGTERM, quit_ads)
event("adsd " + " ".join(sys.argv[1:]))
if Path(os.environ["FIXTURE"], "fail-app").exists():
    sys.exit(3)
if Path(os.environ["FIXTURE"], "close-app").exists():
    sys.exit(0)
signal.pause()
"""


class ProjectLifecycleTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.events = self.root / "events"
        self.environment = os.environ | {"EVENTS": str(self.events), "FIXTURE": str(self.root),
                                         "PATH": f"{self.root}:{os.environ['PATH']}"}
        (self.root / "drvctl").mkdir()
        (self.root / "netfilter").mkdir()
        self.module = self.root / "netfilter/ads_netfilter.ko"
        self.module.write_text(os.uname().release)
        self.install("modinfo", '#!/bin/sh\ncat "$3"\n')
        self.install("make", '#!/bin/sh\necho build >> "$EVENTS"\n'
                     'if test -f "$FIXTURE/stop-build"; then kill -TERM "$PPID"; fi\n'
                     'uname -r > "$2/ads_netfilter.ko"\n')
        self.install("ads_drvctl", CONTROLLER)
        self.install("adsd", ADS)
        self.install("ADS", '#!/bin/sh\nprintf "ADS %s\\n" "$*" >> "$EVENTS"\n')
        self.start_args = ("start", "--bin-dir", str(self.root))

    def install(self, name, source):
        executable = self.root / name
        executable.write_text(source)
        executable.chmod(0o700)

    def command(self, *args):
        return [sys.executable, "-B", "-c", RUN_LIFECYCLE, ROOT / "tools", self.root, *args]

    def run_script(self, *args):
        return subprocess.run(
            self.command(*args), cwd=self.root, env=self.environment,
            capture_output=True, text=True, timeout=8,
        )

    def recorded_events(self):
        return self.events.read_text().splitlines() if self.events.exists() else []

    def test_trial_start_waits_until_the_45_second_deadline(self):
        trial = self.root / "unconfirmed"
        with patch.object(project_lifecycle.subprocess, "Popen") as launch, \
             patch.object(project_lifecycle.time, "monotonic", side_effect=[100, 144.999, 145]), \
             patch.object(project_lifecycle, "stop_requested", return_value=False):
            daemon = launch.return_value.__enter__.return_value
            daemon.wait.side_effect = [subprocess.TimeoutExpired("adsd", 0.2), 0]
            result = project_lifecycle.run_daemon(["adsd"], self.root, None, lambda: False, (trial, "trial-id"))
        self.assertEqual(result, 43)
        self.assertEqual(daemon.wait.call_args_list, [call(timeout=0.2), call(timeout=120)])
        daemon.terminate.assert_called_once_with()

    def launch_ads(self, *extra):
        process = subprocess.Popen(self.command(*self.start_args, *extra), cwd=self.root,
                                   env=self.environment, stdin=subprocess.PIPE)

        def finish():
            process.stdin.close()
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=8)

        self.addCleanup(finish)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and process.poll() is None:
            if "adsd " in self.recorded_events():
                return process
            time.sleep(0.02)
        self.fail(f"ADS did not start ({process.poll()}): {self.recorded_events()}")

    def test_standby_retries_a_lost_receipt_then_rejects_stale_or_extra_parameters(self):
        messages = []

        class Peer(standby.Standby):
            def __init__(self):
                self.device = "lab"

            def exchange(self, frame):
                messages.append(frame)
                if len(messages) == 1:
                    raise OSError()
                params = {"mode": "stopped", "boot_id": frame["boot_id"]}
                if len(messages) == 2:
                    params["boot_id"] = "old"
                if len(messages) == 3:
                    params["extra"] = 1
                command = {"type": "firewall_mode", "command_id": str(uuid.UUID(int=len(messages))),
                           "device_id": "lab", "expires_at": "2099-01-01T00:00:00.123456789Z", "parameters": params}
                return {"result_ack": frame["results"], "commands": [command]}

        with patch.object(standby.time, "sleep"):
            result = Peer().wait("stop", "unload_failed", lambda: True, lambda: len(messages) >= 5)
        self.assertEqual(result, ("stopped", str(uuid.UUID(int=4))))
        self.assertEqual(messages[0]["results"], messages[1]["results"])
        self.assertEqual(messages[0]["results"][0]["reason"], "unload_failed")
        for frame in messages:
            self.assertTrue(frame["snapshot"]["module_loaded"])
            self.assertFalse(frame["snapshot"]["daemon_running"])
            self.assertEqual(frame["results"][0]["status"], "rejected")

    def test_web_stop_unloads_and_monitoring_restarts_in_same_session(self):
        # The real standby transport is exercised by the browser suite.
        command = self.command(*self.start_args, "--device-config", str(self.root / "device.json"))
        command[3] = command[3].replace("raise SystemExit", """
class Standby:
    def __init__(self, path): pass
    def wait(self, command_id, error, loaded, stopping):
        assert not loaded() and not error and command_id == "57cd73cd-f24c-4c62-9aa4-d41bd1bc70fa"
        return ("monitoring", "2dee03bb-45d3-4449-acb7-21b8cbacb454")
project_lifecycle.Standby = Standby
raise SystemExit""")
        self.install("adsd", """#!/usr/bin/env python3
from pathlib import Path
import sys
if "--resume-id" in sys.argv:
    assert sys.argv[sys.argv.index("--resume-id")+1] == "2dee03bb-45d3-4449-acb7-21b8cbacb454"
    sys.exit(0)
marker = Path(sys.argv[sys.argv.index("--stop-request")+1])
marker.write_text("57cd73cd-f24c-4c62-9aa4-d41bd1bc70fa")
sys.exit(42)
""")
        result = subprocess.run(command, cwd=self.root, env=self.environment, capture_output=True,
                                text=True, timeout=8)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.recorded_events(), ["driver start --lab", "driver stop --lab",
                                                   "driver start-monitor --lab", "driver stop --lab"])

    def test_stop_waits_for_ads_before_unloading_and_can_be_repeated(self):
        process = self.launch_ads()
        duplicate = self.run_script(*self.start_args)
        self.assertNotEqual(duplicate.returncode, 0)
        self.assertIn("already", duplicate.stderr)

        for _ in range(2):
            stopped = self.run_script("stop")
            self.assertEqual(stopped.returncode, 0, stopped.stderr)

        self.assertEqual(process.wait(timeout=5), 0)
        self.assertEqual(self.recorded_events(), ["driver start --lab", "adsd ", "adsd exited", "driver stop --lab"])
        self.assertFalse((self.root / "module").exists())

    def test_run_stop_signal_shuts_down_ads_before_unloading(self):
        process = self.launch_ads()
        process.send_signal(signal.SIGTERM)
        self.assertEqual(process.wait(timeout=5), 0)
        self.assertEqual(self.recorded_events(), ["driver start --lab", "adsd ", "adsd exited", "driver stop --lab"])
        self.assertFalse((self.root / "module").exists())

    def test_closing_the_supervisor_pipe_stops_the_privileged_session(self):
        process = self.launch_ads("--stop-on-eof")
        process.stdin.close()
        self.assertEqual(process.wait(timeout=5), 0)
        self.assertEqual(self.recorded_events(), ["driver start --lab", "adsd ", "adsd exited", "driver stop --lab"])

    def test_cancelled_authorization_does_not_load_the_module(self):
        result = subprocess.run(self.command(*self.start_args, "--stop-on-eof"), cwd=self.root,
                                env=self.environment, input="", capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.recorded_events(), [])

    def test_selected_lab_config_is_used_for_start_and_unload(self):
        self.module.write_text("other-kernel")
        self.install("ads_drvctl", CONTROLLER.replace("set -eu\n", 'set -eu\ntest "$PWD" = "$FIXTURE"\n'))
        (self.root / "close-app").touch()
        result = self.run_script(*self.start_args, "--lab-config-dir", str(self.root))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.recorded_events(), ["driver start --lab", "adsd ", "driver stop --lab"])

    def test_standalone_device_rebuilds_bundled_module_before_driver_start(self):
        self.module.write_text("other-kernel")
        (self.root / "close-app").touch()
        result = self.run_script(*self.start_args)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.recorded_events(), ["build", "driver start --lab", "adsd ", "driver stop --lab"])

    def test_stop_during_module_build_does_not_load_driver(self):
        self.module.unlink()
        (self.root / "stop-build").touch()
        result = self.run_script(*self.start_args)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.recorded_events(), ["build"])

    def test_failed_driver_start_does_not_launch_ads(self):
        (self.root / "fail-start").touch()
        result = self.run_script(*self.start_args)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.recorded_events(), ["driver start --lab"])

    def test_ads_startup_failure_unloads_the_module(self):
        (self.root / "fail-app").touch()
        result = self.run_script(*self.start_args)
        self.assertEqual(result.returncode, 3, result.stderr)
        self.assertEqual(self.recorded_events(), ["driver start --lab", "adsd ", "driver stop --lab"])
        self.assertFalse((self.root / "module").exists())

    def test_normal_exit_unloads_the_module_with_the_selected_config(self):
        (self.root / "close-app").touch()
        config = self.root / "module config"
        database = self.root / "policy database"
        result = self.run_script(*self.start_args, "--config", str(config), "--database", str(database))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.recorded_events(), [
            f"ADS --check-policy {database}", f"driver start --config {config}",
            f"adsd --database {database}", "driver stop",
        ])
        self.assertFalse((self.root / "module").exists())

    def test_daemon_uses_the_configured_database_and_rejects_a_mismatch(self):
        (self.root / "close-app").touch()
        database = self.root / "policy database"
        (self.root / "configured-database").write_text(f"{database}\n")
        result = self.run_script(*self.start_args, "--database", str(self.root / "different"))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("differs from policy_database", result.stderr)
        self.assertEqual(self.recorded_events(), [])

        result = self.run_script(*self.start_args)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.recorded_events(), [
            f"ADS --check-policy {database}", "driver start --lab",
            f"adsd --database {database}", "driver stop --lab",
        ])

    def test_stop_retries_failed_unload(self):
        process = self.launch_ads()
        (self.root / "fail-stop").touch()
        result = self.run_script("stop")
        self.assertNotEqual(result.returncode, 0)
        self.assertNotEqual(process.wait(timeout=5), 0)
        self.assertTrue((self.root / "module").exists())

        (self.root / "fail-stop").unlink()
        result = self.run_script("stop")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.root / "module").exists())

    def test_scripts_leave_an_independently_loaded_module_alone(self):
        (self.root / "module").touch()
        result = self.run_script(*self.start_args)
        self.assertNotEqual(result.returncode, 0)
        result = self.run_script("stop")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.recorded_events(), [])
        self.assertTrue((self.root / "module").exists())


if __name__ == "__main__":
    unittest.main()
