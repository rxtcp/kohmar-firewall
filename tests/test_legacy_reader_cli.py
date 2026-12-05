import pathlib
import os
import struct
import subprocess
import sys
import tempfile
import time
import unittest

from process_exit import wait_for_process_exit

BINARY = pathlib.Path(sys.argv.pop(1)).resolve()
STANDALONE = pathlib.Path(sys.argv.pop(1)).resolve()
CONFIG = "sniffer_memory_map_size=8192\nmax_buffer_memory=8192\nbuffer_delay=5\n"


class LegacyReaderCliTest(unittest.TestCase):
    def test_built_reader_enters_the_production_cli(self):
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run([STANDALONE, "unknown"], cwd=directory,
                                    capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 2)
            self.assertIn("Usage: reader", result.stderr)

    def test_extra_cli_arguments_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run([STANDALONE, "console", "extra"], cwd=directory,
                                    capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 2)
            self.assertIn("Usage: reader", result.stderr)

    def test_invalid_configuration_prevents_starting_the_reader(self):
        invalid = ("max_buffer_memory=1\n", "logging=maybe\n", "buffer_delay=-1\n")
        for config in invalid:
            with self.subTest(config=config), tempfile.TemporaryDirectory() as directory:
                (pathlib.Path(directory) / "readerd.conf").write_text(CONFIG + config)
                result = self.invoke("console", directory)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("Invalid readerd.conf", result.stderr)

    def invoke(self, argument, directory, **environment):
        return subprocess.run([BINARY, "--legacy-run", argument], cwd=directory,
                              stdin=subprocess.DEVNULL, capture_output=True, text=True,
                              env=os.environ | environment, timeout=5)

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
                    self.assertEqual(process.wait(timeout=5), 1)
                finally:
                    if process.poll() is None:
                        process.kill()
                _, stderr = process.communicate()
                self.assertIn("open:", stderr)

    def test_daemon_keeps_draining_the_ring_after_detaching_from_stdin(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory)
            (path / "readerd.conf").write_text(CONFIG + "logging=off\n")
            ring = path / "legacy-ring.fixture"
            frames = bytearray(8192)
            struct.pack_into("=IIQQ", frames, 0, 0, 3, 0, 0)
            ring.write_bytes(frames)
            started = self.invoke("daemon", directory, KOHMAR_TEST_REAL_DAEMON="1")
            self.assertEqual(started.returncode, 0, started.stderr)
            monitor = int((path / "daemon.pid").read_text().split()[0])
            try:
                # Publish a small synthetic observation after the parent has reported readiness.
                struct.pack_into("=IIQQ", frames, 0, 1, 3, 1, 0)
                struct.pack_into("=ii", frames, 2048, 1, 20)
                frames[2056] = 0x45
                struct.pack_into("=Q", frames, 4096 - 32, 1)
                with ring.open("r+b") as output:
                    output.seek(2048)
                    output.write(frames[2048:4096])
                    output.seek(0)
                    output.write(frames[:24])
                deadline = time.monotonic() + 3
                while time.monotonic() < deadline:
                    if struct.unpack_from("=i", ring.read_bytes(), 2048)[0] == 0:
                        break
                    time.sleep(0.01)
                else:
                    self.fail("Detached reader did not consume the observation")
                reloaded = self.invoke("reconfig", directory)
                self.assertEqual(reloaded.returncode, 0, reloaded.stdout + reloaded.stderr)
            finally:
                stopped = self.invoke("stop", directory)
            self.assertEqual(stopped.returncode, 0, stopped.stdout + stopped.stderr)
            wait_for_process_exit(monitor)

    def test_daemon_mode_stops_if_fork_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            (pathlib.Path(directory) / "readerd.conf").write_text(CONFIG + "logging=off\n")
            result = self.invoke("daemon", directory)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("Config reading...", result.stdout)

    def test_control_commands_do_not_need_the_working_directory_config(self):
        with tempfile.TemporaryDirectory() as directory:
            for action in ("stop", "reconfig"):
                with self.subTest(action=action):
                    result = self.invoke(action, directory)
                    self.assertEqual(result.returncode, 1)
                    self.assertIn("not running", result.stdout)
                    self.assertNotIn("find config path", result.stderr)


if __name__ == "__main__":
    unittest.main()
