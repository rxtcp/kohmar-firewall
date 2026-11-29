import pathlib
import signal
import subprocess
import sys
import tempfile
import unittest

BINARY = pathlib.Path(sys.argv.pop(1)).resolve()
CONFIG = "sniffer_memory_map_size=8192\nmax_buffer_memory=8192\nbuffer_delay=5\n"


class LegacyReaderCliTest(unittest.TestCase):
    def invoke(self, argument, directory):
        return subprocess.run([BINARY, "--legacy-run", argument], cwd=directory,
                              capture_output=True, text=True, timeout=5)

    def test_missing_config_exits_before_opening_the_device(self):
        with tempfile.TemporaryDirectory() as directory:
            result = self.invoke("console", directory)
            self.assertEqual(result.returncode, 1)
            self.assertIn("find config path:", result.stderr)

    def test_console_reports_missing_device(self):
        with tempfile.TemporaryDirectory() as directory:
            (pathlib.Path(directory) / "readerd.conf").write_text(CONFIG + "logging=off\n")
            with subprocess.Popen([BINARY, "--legacy-run", "console"], cwd=directory,
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, text=True) as process:
                try:
                    self.assertEqual(process.wait(timeout=5), 255)
                finally:
                    if process.poll() is None:
                        process.kill()
                _, stderr = process.communicate()
                self.assertIn("open:", stderr)

    def test_daemon_modes_report_missing_worker_or_send_requested_signal(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory)
            (path / "readerd.conf").write_text(CONFIG)
            for action, expected_signal, failure in [
                ("stop", signal.SIGTERM, "Stop exception"),
                ("reconfig", signal.SIGUSR1, "send signal exception"),
            ]:
                with self.subTest(action=action):
                    (path / "worker.pid").write_text("")
                    missing = self.invoke(action, directory)
                    self.assertEqual(missing.returncode, 1, missing.stderr)
                    self.assertIn(failure, missing.stdout)
                    (path / "worker.pid").write_text("926")
                    running = self.invoke(action, directory)
                    self.assertEqual(running.returncode, 0, running.stderr)
                    self.assertIn(f"signal {int(expected_signal)} to 926", running.stdout)

    def test_daemon_mode_stops_if_fork_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            (pathlib.Path(directory) / "readerd.conf").write_text(CONFIG + "logging=off\n")
            result = self.invoke("daemon", directory)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("Config reading...", result.stdout)


if __name__ == "__main__":
    unittest.main()
