import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

BINARY = pathlib.Path(sys.argv.pop(1)).resolve()

CONFIG = (
    "path_to_ads_drv=/test/module\n"
    "iface=lo\n"
    "priority=last\n"
    "targert=local_out\n"
    "drop_packets=off\n"
    "sniffer_memory_map_size=8192\n"
    "min_packet_size=64\n"
    "logging=off\n"
)

SHUTDOWN = [
    "system rmmod ads_netfilter",
    "unlink /dev/ads_drv_setup",
    "unlink /dev/ads_sniff_mmap",
]

START_WITHOUT_SNIFFER = [
    "system modprobe nf_defrag_ipv4",
    "system insmod /test/module/ads_netfilter.ko",
    "mknod /dev/ads_drv_setup 20600 232:0",
    "chmod /dev/ads_drv_setup 600",
    "open /dev/ads_drv_setup 1",
    "write 431 nologging",
    "close 431",
]


class DriverControlTest(unittest.TestCase):
    def invoke(self, *arguments, config=CONFIG, devices="241 ads_sniff_mmap\n", **env):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory)
            if config is not None:
                (path / "module.conf").write_text(config)
            (path / "proc-devices.fixture").write_text(devices)
            environment = {key: value for key, value in os.environ.items()
                           if not key.startswith("DRVCTL_")}
            result = subprocess.run([BINARY, *arguments], cwd=directory, text=True,
                                    capture_output=True, timeout=5, env=environment | env)
        operations = [line.removeprefix("operation ") for line in result.stdout.splitlines()
                      if line.startswith("operation ")]
        return result, operations

    def test_invalid_invocation_prints_usage_without_device_operations(self):
        for arguments in [(), ("unknown",), ("start", "stop")]:
            with self.subTest(arguments=arguments):
                result, operations = self.invoke(*arguments)
                self.assertEqual(result.returncode, 0)
                self.assertIn("Usage ads_drvctl start|stop|restart", result.stdout)
                self.assertEqual(operations, [])

    def test_start_configures_devices_and_emits_commands_in_order(self):
        result, operations = self.invoke("start")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(operations, START_WITHOUT_SNIFFER[:5] + [
            "write 431 pr last",
            "write 431 tt local_out",
            "write 431 if lo",
            "write 431 pass_packets",
            "write 431 bf 8192",
            "write 431 mf 0",
            "write 431 mg 0",
            "write 431 ms 64",
            "write 431 sniffer",
            "mknod /dev/ads_sniff_mmap 20600 241:0",
            "chmod /dev/ads_sniff_mmap 600",
        ] + START_WITHOUT_SNIFFER[5:])

    def test_missing_config_uses_defaults(self):
        result, operations = self.invoke("start", config=None)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Error reading config file module.conf", result.stderr)
        for expected in ["system insmod ./ads_netfilter.ko", "write 431 if eth0",
                         "write 431 pass_packets", "write 431 bf 41943040",
                         "write 431 tt local_both", "write 431 pr first",
                         "write 431 ms 0", "write 431 logging"]:
            self.assertIn(expected, operations)

    def test_start_with_sniffer_off_configures_only_logging(self):
        result, operations = self.invoke("start", config=CONFIG + "sniffer=off\n")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(operations, START_WITHOUT_SNIFFER)

    def test_missing_mmap_device_fails_before_configuring_logging(self):
        result, operations = self.invoke("start", devices="232 ads_sniffer\n")
        self.assertEqual(result.returncode, 1)
        self.assertIn("ads_sniff_mmap not found", result.stdout)
        self.assertIn("write 431 sniffer", operations)
        self.assertNotIn("write 431 nologging", operations)
        self.assertIn("system rmmod ads_netfilter", operations)

    def test_start_aborts_on_setup_errors(self):
        for failure in ("DRVCTL_MKNOD_FAIL", "DRVCTL_CHMOD_FAIL", "DRVCTL_WRITE_FAIL"):
            with self.subTest(failure=failure):
                result, operations = self.invoke("start", **{failure: "1"})
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("write 431 sniffer", operations)
                self.assertTrue(any("rmmod" in op for op in operations))

    def test_reuses_matching_existing_node_and_preserves_a_conflicting_path(self):
        valid, operations = self.invoke("start", DRVCTL_EXISTING="device")
        self.assertEqual(valid.returncode, 0, valid.stderr)
        self.assertIn("chmod /dev/ads_drv_setup 600", operations)
        conflict, operations = self.invoke("start", DRVCTL_EXISTING="file")
        self.assertNotEqual(conflict.returncode, 0)
        self.assertNotIn("chmod /dev/ads_drv_setup 600", operations)
        self.assertNotIn("unlink /dev/ads_drv_setup", operations)

    def test_failed_module_load_does_not_open_device(self):
        result, operations = self.invoke("start", DRVCTL_INSMOD_FAIL="1")
        self.assertEqual(result.returncode, 1)
        self.assertIn("Unable to install module!", result.stdout)
        self.assertEqual(operations, START_WITHOUT_SNIFFER[:2])

    def test_failed_defrag_dependency_load_prevents_partial_startup(self):
        result, operations = self.invoke("start", DRVCTL_SYSTEM_FAIL="1")
        self.assertEqual(result.returncode, 1)
        self.assertIn("IPv4 defragmentation", result.stderr)
        self.assertEqual(operations, START_WITHOUT_SNIFFER[:1])

    def test_failed_setup_open_rolls_back_without_writing(self):
        result, operations = self.invoke("start", config=CONFIG + "sniffer=off\n",
                                         DRVCTL_OPEN_FAIL="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Can't access character data device", result.stdout)
        self.assertFalse(any(op.startswith("write") for op in operations))
        self.assertTrue(any("rmmod" in op for op in operations))

    def test_stop_and_restart_remove_devices_after_successful_unload(self):
        stopped, operations = self.invoke("stop")
        self.assertEqual(stopped.returncode, 0)
        self.assertEqual(operations, SHUTDOWN)
        restarted, operations = self.invoke("restart", config=CONFIG + "sniffer=off\n")
        self.assertEqual(restarted.returncode, 0)
        self.assertEqual(operations, SHUTDOWN + START_WITHOUT_SNIFFER)

    def test_failed_unload_stops_restart_before_loading_module(self):
        result, operations = self.invoke("restart", DRVCTL_SYSTEM_FAIL="1")
        self.assertEqual(result.returncode, 1)
        self.assertIn("Unable to unload module!", result.stdout)
        self.assertEqual(operations, SHUTDOWN[:1])


if __name__ == "__main__":
    unittest.main()
