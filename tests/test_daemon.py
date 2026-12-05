import fcntl
import os
import pathlib
import subprocess
import sys
import tempfile
import time
import unittest

from process_exit import wait_for_process_exit

BINARY = pathlib.Path(sys.argv.pop(1)).resolve()


class DaemonTest(unittest.TestCase):
    def run_case(self, operation, directory):
        return subprocess.run([BINARY, operation], cwd=directory, stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=5)

    def wait_for(self, directory, name):
        path = pathlib.Path(directory) / name
        deadline = time.monotonic() + 4
        while time.monotonic() < deadline:
            if path.exists() and path.read_text().strip():
                return int(path.read_text().strip())
            time.sleep(0.01)
        self.fail(f"Worker did not write {name}")

    def test_detached_worker_waits_with_closed_input_and_handles_real_signals(self):
        with tempfile.TemporaryDirectory() as directory:
            started = self.run_case("daemon", directory)
            self.assertEqual(started.returncode, 0, started.stderr)
            pid = self.wait_for(directory, "worker-started")
            monitor = int((pathlib.Path(directory) / "daemon.pid").read_text().split()[0])
            try:
                duplicate = self.run_case("daemon", directory)
                self.assertNotEqual(duplicate.returncode, 0)
                reloaded = self.run_case("reload", directory)
                self.assertEqual(reloaded.returncode, 0, reloaded.stderr)
                self.assertEqual(self.wait_for(directory, "worker-reloaded"), pid)
            finally:
                stopped = self.run_case("stop", directory)
            self.assertEqual(stopped.returncode, 0, stopped.stderr)
            self.assertEqual(self.wait_for(directory, "worker-stopped"), pid)
            wait_for_process_exit(monitor)

    def test_parent_reports_worker_start_error(self):
        with tempfile.TemporaryDirectory() as directory:
            failed = self.run_case("failed-start", directory)
            self.assertNotEqual(failed.returncode, 0)
            self.assertIn("Daemon did not start", failed.stderr)
            self.assertFalse((pathlib.Path(directory) / "worker-started").exists())

    def test_setup_errors_reach_the_caller(self):
        failures = {
            "no-pipe": "Cannot create daemon startup pipe",
            "no-launch": "Cannot fork daemon",
            "no-detach": "Cannot detach daemon",
            "no-session": "Cannot create daemon session",
            "no-null": "Cannot open /dev/null",
        }
        for operation, message in failures.items():
            with self.subTest(operation=operation), tempfile.TemporaryDirectory() as directory:
                result = self.run_case(operation, directory)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(message, result.stderr)
                self.assertFalse((pathlib.Path(directory) / "worker-started").exists())

    def test_monitor_reports_missing_start_handler_and_unreadable_worker_settings(self):
        for operation, message in (("no-start-handler", "Cannot start daemon worker"),
                                   ("bad-worker-config", "Cannot read the daemon worker configuration")):
            with self.subTest(operation=operation), tempfile.TemporaryDirectory() as directory:
                result = self.run_case(operation, directory)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(message, result.stdout)
                self.assertFalse((pathlib.Path(directory) / "worker-started").exists())

    def test_monitor_reports_fork_error_without_publishing_a_worker(self):
        with tempfile.TemporaryDirectory() as directory:
            result = self.run_case("no-fork", directory)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Cannot fork daemon worker", result.stdout)
            self.assertFalse((pathlib.Path(directory) / "worker.pid").exists())

    def test_monitor_restarts_a_worker_terminated_by_a_signal(self):
        with tempfile.TemporaryDirectory() as directory:
            with subprocess.Popen([BINARY, "restart"], cwd=directory, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as monitor:
                try:
                    before = self.wait_for(directory, "previous-worker")
                    after = self.wait_for(directory, "worker-started")
                    self.assertNotEqual(before, after)
                    self.assertEqual(self.wait_for(directory, "worker-config"), 98)
                    stopped = self.run_case("stop", directory)
                    self.assertEqual(stopped.returncode, 0, stopped.stderr)
                    output, errors = monitor.communicate(timeout=5)
                    self.assertEqual(monitor.returncode, 0, errors)
                    self.assertIn("terminated by signal", output)
                    self.assertEqual(self.wait_for(directory, "worker-stopped"), after)
                finally:
                    if monitor.poll() is None:
                        monitor.terminate()

    def test_worker_stops_when_its_monitor_disappears(self):
        with tempfile.TemporaryDirectory() as directory:
            with subprocess.Popen([BINARY, "monitor"], cwd=directory, stdout=subprocess.DEVNULL) as monitor:
                worker = self.wait_for(directory, "worker-started")
                monitor.kill()
                monitor.wait(timeout=5)
                try:
                    self.assertEqual(self.wait_for(directory, "worker-stopped"), worker)
                    wait_for_process_exit(worker)
                finally:
                    if not (pathlib.Path(directory) / "worker-stopped").exists():
                        self.run_case("stop", directory)

    def test_repeated_worker_crashes_end_the_restart_loop(self):
        with tempfile.TemporaryDirectory() as directory:
            result = self.run_case("crash-loop", directory)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("crashed repeatedly", result.stdout)
            self.assertGreaterEqual(len((pathlib.Path(directory) / "crashes").read_text().splitlines()), 2)
            self.assertLessEqual(len((pathlib.Path(directory) / "crashes").read_text().splitlines()), 6)

    def test_empty_and_failed_pid_operations_release_their_descriptors(self):
        with tempfile.TemporaryDirectory() as directory:
            (pathlib.Path(directory) / "worker.pid").touch()
            for operation in ("empty-pid", "failed-pid-write"):
                with self.subTest(operation=operation):
                    result = self.run_case(operation, directory)
                    self.assertEqual(result.returncode, 0, result.stderr)

    def test_stale_and_invalid_pid_files_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "worker.pid"
            for value in ("", "9" * 128, "123 456", "123\n", "1 20\n", "10x 20\n", "123 \n",
                          "123 x\n", "2147483647 20\n", "999999999999999 1\n", "not a pid\n"):
                with self.subTest(value=value), path.open("w") as file:
                    fcntl.flock(file, fcntl.LOCK_EX)
                    file.write(value)
                    file.flush()
                    result = self.run_case("stop", directory)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("not running", result.stderr)

    def test_pid_file_must_be_private_and_cannot_be_a_link(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            path = root / "worker.pid"
            def rejects_file():
                result = self.run_case("publish-pid", directory)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("Cannot open PID file", result.stderr)
                self.assertIn("not running", self.run_case("stop", directory).stderr)

            path.mkdir()
            rejects_file()
            path.rmdir()
            other = root / "other.pid"
            other.write_text("1 0\n")
            path.symlink_to(other)
            rejects_file()
            path.unlink()
            os.link(other, path)
            rejects_file()
            other.unlink()
            path.chmod(0o666)
            rejects_file()
            self.assertEqual(path.read_text(), "1 0\n")


if __name__ == "__main__":
    unittest.main()
