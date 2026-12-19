import fcntl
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
    "target=local_out\n"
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
    "mknod /dev/ads_drv_setup 20600 243:0",
    "chmod /dev/ads_drv_setup 600",
    "open /dev/ads_drv_setup 1",
    "write 431 nologging",
    "close 431",
]


class DriverControlTest(unittest.TestCase):
    def invoke(self, *arguments, config=CONFIG, devices="243 ads_sniffer\n241 ads_sniff_mmap\n", locked=False,
               lab=True, config_mode=0o600, config_symlink=False, **env):
        with tempfile.TemporaryDirectory(dir="/tmp") as directory:
            path = pathlib.Path(directory)
            settings = path / "module.conf"
            if config is not None:
                target = path / "alternate.conf" if config_symlink else settings
                target.write_text(config)
                target.chmod(config_mode)
                if config_symlink:
                    settings.symlink_to(target)
            arguments = [str(settings) if arg == "{config}" else arg for arg in arguments]
            if lab and arguments:
                arguments.append("--lab")
            (path / "proc-devices.fixture").write_text(devices)
            environment = {key: value for key, value in os.environ.items()
                           if not key.startswith("DRVCTL_")}
            with (path / "drvctl.fixture.lock").open("w") as lock:
                if locked:
                    fcntl.flock(lock, fcntl.LOCK_EX)
                result = subprocess.run([BINARY, *arguments], cwd=directory, text=True,
                                        capture_output=True, timeout=5,
                                        env=environment | {"DRVCTL_FIXTURE_DIR": directory} | env)
        operations = [line.removeprefix("operation ") for line in result.stdout.splitlines()
                      if line.startswith("operation ")]
        return result, operations

    def test_invalid_invocation_prints_usage_without_device_operations(self):
        for arguments in [(), ("unknown",), ("start", "stop")]:
            with self.subTest(arguments=arguments):
                result, operations = self.invoke(*arguments)
                self.assertEqual(result.returncode, 2)
                self.assertIn("Usage ads_drvctl start|stop|restart", result.stdout)
                self.assertEqual(operations, [])

    def test_start_rejects_an_implicit_working_directory_config(self):
        result, operations = self.invoke("start", lab=False)
        self.assertEqual(result.returncode, 2)
        self.assertIn("--config", result.stdout)
        self.assertEqual(operations, [])

    def test_installed_start_rejects_writable_or_symlink_configuration(self):
        for options in ({"config_mode": 0o662}, {"config_symlink": True}, {"DRVCTL_FOREIGN_PARENT": "1"}):
            with self.subTest(options=options):
                result, operations = self.invoke("start", "--config", "{config}", lab=False, **options)
                self.assertEqual(result.returncode, 1)
                self.assertIn("Untrusted path", result.stderr)
                self.assertEqual(operations, [])

    def test_installed_filter_uses_absolute_tools_and_a_clean_environment(self):
        config = (CONFIG.replace("drop_packets=off", "drop_packets=on") +
                  "policy_loader=/test/bin/ADS\npolicy_database=/test/policy.sqlite\n")
        result, operations = self.invoke("start", "--config", "{config}", lab=False, config=config,
                                         DRVCTL_CHECK_ENV="1", QT_PLUGIN_PATH="/fixture/plugins")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(operations[:2], [
            "system /usr/bin/kmod modprobe nf_defrag_ipv4",
            "system /usr/bin/kmod insmod /test/module/ads_netfilter.ko",
        ])
        self.assertLess(operations.index("system /test/bin/ADS --load-policy /test/policy.sqlite"),
                        operations.index("write 431 drop_packets"))
        for config_override in ("path_to_ads_drv=relative\n", "policy_loader=ADS\n",
                                "policy_database=../policy.sqlite\n"):
            result, operations = self.invoke("start", "--config", "{config}", lab=False,
                                             config=config + config_override)
            self.assertEqual(result.returncode, 1)
            self.assertIn("Untrusted path", result.stderr)
            self.assertEqual(operations, [])

    def test_timed_out_policy_load_does_not_activate_filter_and_cleans_up(self):
        config = CONFIG.replace("drop_packets=off", "drop_packets=on") + "policy_database=/test/policy.sqlite\n"
        result, operations = self.invoke("start", config=config, DRVCTL_POLICY_TIMEOUT="1")
        self.assertEqual(result.returncode, 1)
        self.assertIn("timed out", result.stderr)
        self.assertIn("kill -431", operations)
        self.assertNotIn("write 431 drop_packets", operations)
        self.assertEqual(operations[-2:], SHUTDOWN[:2])
        retried, operations = self.invoke("start", config=config)
        self.assertEqual(retried.returncode, 0, retried.stderr)
        self.assertIn("write 431 drop_packets", operations)

    def test_start_configures_devices_and_emits_commands_in_order(self):
        result, operations = self.invoke("start")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(operations, START_WITHOUT_SNIFFER[:6] + [
            "write 431 pr last",
            "write 431 tt local_out",
            "write 431 if lo",
            "write 431 bf 8192",
            "write 431 ms 64",
            "write 431 pass_packets",
            "write 431 sniffer",
            "mknod /dev/ads_sniff_mmap 20600 241:0",
            "chmod /dev/ads_sniff_mmap 600",
        ] + START_WITHOUT_SNIFFER[6:])

    def test_start_uses_defaults_when_optional_settings_are_omitted(self):
        config = "path_to_ads_drv=/test/module\niface=lo\n"
        result, operations = self.invoke("start", config=config)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(operations, START_WITHOUT_SNIFFER[:5] + [
            "write 431 logging",
            "write 431 pr first",
            "write 431 tt local_both",
            "write 431 if lo",
            "write 431 bf 41943040",
            "write 431 ms 0",
            "write 431 pass_packets",
            "write 431 sniffer",
            "mknod /dev/ads_sniff_mmap 20600 241:0",
            "chmod /dev/ads_sniff_mmap 600",
        ] + START_WITHOUT_SNIFFER[6:])

    def test_start_and_restart_reject_misspelled_target_without_device_operations(self):
        for action in ("start", "restart"):
            for config in (CONFIG.replace("target=", "targert="), CONFIG + "targert=pre_routing\n"):
                with self.subTest(action=action, config=config):
                    result, operations = self.invoke(action, config=config)
                    self.assertEqual(result.returncode, 1)
                    self.assertIn("unknown key targert", result.stderr)
                    self.assertEqual(operations, [])

    def test_missing_config_does_not_load_module_with_unrequested_defaults(self):
        result, operations = self.invoke("start", config=None)
        self.assertEqual(result.returncode, 1)
        self.assertIn("module.conf", result.stderr)
        self.assertEqual(operations, [])

    def test_restart_preserves_the_running_module_when_configuration_is_invalid(self):
        for config in (None, CONFIG + "priority=unknown\n", CONFIG + "target=unknown\n",
                       CONFIG + "sniffer_memory_map_size=1\n", CONFIG + "drop_pakets=on\n"):
            with self.subTest(config=config):
                result, operations = self.invoke("restart", config=config)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(operations, [])

    def test_monitoring_start_never_activates_configured_filter(self):
        config = CONFIG.replace("drop_packets=off", "drop_packets=on") + "policy_database=/test/policy.sqlite\n"
        result, operations = self.invoke("start-monitor", config=config)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("write 431 pass_packets", operations)
        self.assertIn("write 431 sniffer", operations)
        self.assertNotIn("write 431 drop_packets", operations)

    def test_filtering_requires_an_explicit_database_shared_with_ads(self):
        config = CONFIG.replace("drop_packets=off", "drop_packets=on")
        result, operations = self.invoke("start", config=config)
        self.assertEqual(result.returncode, 1)
        self.assertIn("policy_database", result.stderr)
        self.assertEqual(operations, [])

    def test_concurrent_command_leaves_module_and_device_nodes_untouched(self):
        for action in ("start", "stop", "restart"):
            with self.subTest(action=action):
                result, operations = self.invoke(action, locked=True)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(operations, [])
                self.assertIn("in progress", result.stderr)

    def test_restart_checks_the_database_before_unloading_the_running_filter(self):
        config = CONFIG.replace("drop_packets=off", "drop_packets=on") + "policy_database=/test/policy.sqlite\n"
        result, operations = self.invoke("restart", config=config, DRVCTL_POLICY_FAIL="1")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(operations, ["system ADS --check-policy /test/policy.sqlite"])

    def test_restart_keeps_the_running_module_if_the_replacement_cannot_be_loaded(self):
        for config, env in ((CONFIG + "iface=adsabsent0\n", {}), (CONFIG, {"DRVCTL_NO_MODULE": "1"})):
            with self.subTest(config=config, env=env):
                result, operations = self.invoke("restart", config=config, **env)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(operations, [])

    def test_rollback_removes_a_reused_node_matching_the_unloaded_module(self):
        result, operations = self.invoke("start", DRVCTL_EXISTING="device", DRVCTL_WRITE_FAIL="1")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(operations[-2:], SHUTDOWN[:2])

    def test_invalid_module_configuration_fails_before_loading_any_module(self):
        for assignment in ("sniffer=maybe", "drop_packets=yes", "logging=flase", "iface=",
                           "path_to_ads_drv=", "min_packet_size=-1", "sniffer_memory_map_size=20bytes"):
            with self.subTest(assignment=assignment):
                result, operations = self.invoke("start", config=CONFIG + assignment + "\n")
                self.assertEqual(result.returncode, 1)
                self.assertIn("Invalid configuration", result.stderr)
                self.assertEqual(operations, [])

    def test_start_with_sniffer_off_configures_only_logging(self):
        result, operations = self.invoke("start", config=CONFIG + "sniffer=off\n")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(operations, START_WITHOUT_SNIFFER)

    def test_start_with_sniffer_off_keeps_filter_hooks_when_drop_is_enabled(self):
        config = (CONFIG.replace("drop_packets=off", "drop_packets=on") +
                  "sniffer=off\npolicy_database=/test/policy.sqlite\n")
        result, operations = self.invoke("start", config=config)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(operations, START_WITHOUT_SNIFFER[:6] + [
            "write 431 pr last", "write 431 tt local_out", "write 431 if lo",
            "system ADS --load-policy /test/policy.sqlite", "write 431 drop_packets",
            "write 431 filter",
        ] + START_WITHOUT_SNIFFER[6:])

    def test_failed_policy_load_prevents_filter_registration(self):
        config = CONFIG.replace("drop_packets=off", "drop_packets=on") + "policy_database=/test/policy.sqlite\n"
        result, operations = self.invoke("start", config=config, DRVCTL_POLICY_FAIL="1")
        self.assertEqual(result.returncode, 1)
        self.assertIn("system ADS --load-policy /test/policy.sqlite", operations)
        self.assertNotIn("write 431 sniffer", operations)
        self.assertNotIn("write 431 drop_packets", operations)
        self.assertNotIn("write 431 filter", operations)
        self.assertIn("system rmmod ads_netfilter", operations)

    def test_missing_mmap_device_rolls_back_after_configuring_logging_before_the_hook(self):
        result, operations = self.invoke("start", devices="243 ads_sniffer\n")
        self.assertEqual(result.returncode, 1)
        self.assertIn("ads_sniff_mmap not found", result.stderr)
        self.assertIn("write 431 sniffer", operations)
        self.assertLess(operations.index("write 431 nologging"), operations.index("write 431 sniffer"))
        self.assertIn("system rmmod ads_netfilter", operations)

    def test_unregistered_setup_device_does_not_create_a_guessed_node(self):
        result, operations = self.invoke("start", devices="Block devices:\n243 ads_sniffer\n")
        self.assertEqual(result.returncode, 1)
        self.assertIn("ads_sniffer not found", result.stderr)
        self.assertEqual(operations, START_WITHOUT_SNIFFER[:2] + SHUTDOWN[:1])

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

    def test_start_rejects_spawn_wait_and_signal_failures(self):
        for failure, expected_operations in (
            ("DRVCTL_SPAWN_FAIL", 2),
            ("DRVCTL_TOOL_TERMINATED", 2),
            ("DRVCTL_WAIT_FAIL", 1),
        ):
            with self.subTest(failure=failure):
                result, operations = self.invoke("start", **{failure: "1"})
                self.assertEqual(result.returncode, 1)
                self.assertEqual(operations, START_WITHOUT_SNIFFER[:expected_operations])

    def test_interrupted_wait_and_write_resume_setup(self):
        result, operations = self.invoke("start", config=CONFIG + "sniffer=off\n",
                                         DRVCTL_WAIT_INTERRUPTED="1", DRVCTL_WRITE_INTERRUPTED="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(operations, START_WITHOUT_SNIFFER[:5] + ["write 431 nologging"]
                         + START_WITHOUT_SNIFFER[5:])

    def test_short_write_and_failed_close_roll_back_setup(self):
        for failure in ("DRVCTL_SHORT_WRITE", "DRVCTL_CLOSE_FAIL"):
            with self.subTest(failure=failure):
                result, operations = self.invoke("start", config=CONFIG + "sniffer=off\n", **{failure: "1"})
                self.assertEqual(result.returncode, 1)
                self.assertEqual(operations, START_WITHOUT_SNIFFER + SHUTDOWN[:2])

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
        installed = {"DRVCTL_EXISTING": "device", "DRVCTL_CAPTURE_EXISTING": "device"}
        stopped, operations = self.invoke("stop", **installed)
        self.assertEqual(stopped.returncode, 0)
        self.assertEqual(operations, SHUTDOWN)
        restarted, operations = self.invoke("restart", config=CONFIG + "sniffer=off\n")
        self.assertEqual(restarted.returncode, 0)
        self.assertEqual(operations, SHUTDOWN[:1] + START_WITHOUT_SNIFFER)

    def test_stop_preserves_regular_file_and_device_with_unrelated_major(self):
        stopped, operations = self.invoke("stop", DRVCTL_EXISTING="file",
                                          DRVCTL_CAPTURE_EXISTING="foreign")
        self.assertEqual(stopped.returncode, 0)
        self.assertEqual(operations, SHUTDOWN[:1])

    def test_stop_reports_cleanup_failure_and_still_checks_the_other_device(self):
        result, operations = self.invoke("stop", DRVCTL_EXISTING="device",
                                         DRVCTL_CAPTURE_EXISTING="device", DRVCTL_UNLINK_FAIL="1")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(operations, SHUTDOWN)

    def test_failed_unload_stops_restart_before_loading_module(self):
        result, operations = self.invoke("restart", DRVCTL_SYSTEM_FAIL="1")
        self.assertEqual(result.returncode, 1)
        self.assertIn("Unable to unload module!", result.stdout)
        self.assertEqual(operations, SHUTDOWN[:1])

    def test_failed_replacement_after_unload_does_not_activate_filter(self):
        result, operations = self.invoke("restart", DRVCTL_INSMOD_FAIL="1")
        self.assertEqual(result.returncode, 1)
        self.assertIn("exited with status 1", result.stderr)
        self.assertEqual(operations, SHUTDOWN[:1] + START_WITHOUT_SNIFFER[:2])


if __name__ == "__main__":
    unittest.main()
