import fcntl
import pathlib
import signal
import subprocess
import sys
import tempfile
import unittest

BINARY = pathlib.Path(sys.argv.pop(1)).resolve()


class DaemonTest(unittest.TestCase):
    def run_case(self, operation, directory):
        return subprocess.run([BINARY, operation], cwd=directory, capture_output=True,
                              text=True, timeout=5)

    def test_reload_and_terminate_call_the_registered_callback(self):
        with tempfile.TemporaryDirectory() as directory:
            reload = self.run_case("reload", directory)
            self.assertEqual(reload.returncode, 0, reload.stderr)
            self.assertIn("reload callback", reload.stdout)
            terminate = self.run_case("terminate", directory)
            self.assertEqual(terminate.returncode, 2, terminate.stderr)
            self.assertIn("stop callback", terminate.stdout)

    def test_worker_reports_failed_start_and_returns_terminate_status(self):
        with tempfile.TemporaryDirectory() as directory:
            result = self.run_case("worker-fails", directory)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("start callback\n", result.stdout)
            self.assertIn("Create work thread failed\n", result.stdout)

    def test_setup_reports_fork_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            result = self.run_case("fork-fails", directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("fork error", result.stdout)

    def test_setup_failure_reports_the_system_call_stage(self):
        for stage, message in {
            "limits": "can`t get RLIMIT_NOFILE",
            "session": "setsig error",
            "signals": "can`t ignore SIGHUP",
            "second-fork": "fork error",
            "directory": "can`t chdir() to /",
            "null": "bad file descriptors",
            "first-dup": "bad file descriptors",
            "second-dup": "bad file descriptors",
        }.items():
            with self.subTest(stage=stage), tempfile.TemporaryDirectory() as directory:
                result = self.run_case(f"setup-{stage}", directory)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(message, result.stdout)

    def test_setup_parent_exits_at_either_fork_and_child_publishes_pid(self):
        for stage, forks in [("first-parent", 1), ("second-parent", 2), ("complete", 2)]:
            with self.subTest(stage=stage), tempfile.TemporaryDirectory() as directory:
                result = self.run_case(f"setup-{stage}", directory)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                lines = result.stdout.splitlines()
                self.assertEqual(lines[:forks], [f"fork {i + 1}" for i in range(forks)])
                pid = pathlib.Path(directory) / "daemon.pid"
                if stage == "complete":
                    self.assertEqual(lines[forks:-1], [f"close inherited {i}" for i in range(3)])
                    self.assertEqual(lines[-1], "setup complete")
                    self.assertGreater(int(pid.read_text()), 0)
                else:
                    self.assertEqual(len(lines), forks)
                    self.assertFalse(pid.exists())

    def test_successful_worker_processes_reload_and_terminates(self):
        for configured in (True, False):
            with self.subTest(configured=configured), tempfile.TemporaryDirectory() as directory:
                mode = "worker-waits" if configured else "worker-waits-without-reload"
                result = self.run_case(mode, directory)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertIn("start callback", result.stdout)
                self.assertEqual("reload callback" in result.stdout, configured)

    def test_fatal_signal_reports_backtrace_and_requests_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            result = self.run_case("fatal-handler", directory)
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn("== Backtrace ==", result.stdout)
            self.assertIn("stop callback", result.stdout)
            result = self.run_case("terminate-without-callback", directory)
            self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
            self.assertNotIn("stop callback", result.stdout)

    def test_running_instances_keep_their_locks_and_missing_pids_are_reported(self):
        with tempfile.TemporaryDirectory() as directory:
            result = self.run_case("missing-pids", directory)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("Daemon is not running", result.stdout)
            self.assertEqual(result.stdout.splitlines().count("Error. Worker daemon is not running"), 2)

            path = pathlib.Path(directory)
            with (path / "daemon.pid").open("w") as daemon, (path / "worker.pid").open("w") as worker:
                fcntl.lockf(daemon, fcntl.LOCK_EX)
                fcntl.lockf(worker, fcntl.LOCK_EX)
                result = self.run_case("pid-locks", directory)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(result.stdout.splitlines(), ["1", "1"])
                setup = self.run_case("setup-complete", directory)
                self.assertEqual(setup.returncode, 1, setup.stdout + setup.stderr)
                self.assertIn("Daemon is already running", setup.stdout)

    def test_monitor_restarts_one_worker_and_waits_for_its_replacement(self):
        with tempfile.TemporaryDirectory() as directory:
            result = self.run_case("monitor", directory)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            lines = result.stdout.splitlines()
            self.assertEqual(lines.count("first worker requests restart"), 1)
            self.assertEqual(lines.count("replacement worker started"), 1)
            restart = lines.index("Monitor: children restart")
            stopped = lines.index("Monitor: children stopped")
            self.assertLess(restart, stopped)
            self.assertEqual(lines[-1], "Monitor: stopped")

            path = pathlib.Path(directory)
            initial = int((path / "worker.started").read_text())
            current = int((path / "worker.pid").read_text())
            self.assertGreater(current, 0)
            self.assertNotEqual(current, initial)

    def test_service_uses_distinct_daemon_and_worker_pid_files(self):
        with tempfile.TemporaryDirectory() as directory:
            result = self.run_case("pid-files", directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            path = pathlib.Path(directory)
            daemon_pid = int((path / "daemon.pid").read_text())
            self.assertGreater(daemon_pid, 0)
            self.assertEqual((path / "worker.pid").read_text(), "431")
            self.assertEqual(result.stdout.splitlines(), [
                f"signal {int(signal.SIGUSR1)} to 431",
                f"signal {int(signal.SIGTERM)} to 431",
                f"signal {int(signal.SIGTERM)} to {daemon_pid}",
            ])


if __name__ == "__main__":
    unittest.main()
