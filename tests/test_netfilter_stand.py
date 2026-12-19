"""Exercise the loaded module on an isolated Linux VM configured for loopback."""

import contextlib
import ctypes
import errno
import mmap
import os
import pathlib
import shutil
import socket
import sqlite3
import stat
import subprocess
import tempfile
import struct
import threading
import time
import unittest

FRAME_SIZE = 2048
RING_SIZE = max(8192, mmap.PAGESIZE)
SETUP_DEVICE = "/dev/ads_drv_setup"
RING_DEVICE = "/dev/ads_sniff_mmap"
NETLINK_GENERIC = 16
NLMSG_ERROR = 2
GENL_ID_CTRL = 16
CTRL_CMD_GETFAMILY = 3
CTRL_ATTR_FAMILY_ID = 1
CTRL_ATTR_FAMILY_NAME = 2
ADS_FAMILY_NAME = b"kohmar_firewall\0"
ADS_REQUEST = 1
ADS_COMMAND = 1
ADS_REPLY = 2
ADS_RULES = 3
ADS_VERSION = 3
RING_VERSION = 3
CAPTURE_INFO_SIZE = struct.calcsize("=IIQQ")
ANY_SOURCE = 1
ANY_DESTINATION = 2
RULE_PAGE_SIZE = 64
RULE = struct.Struct("=iIIiIiIII")
LISTED_RULE = struct.Struct("=iIIiIiIIIII")
NLM_F_REQUEST = 1
DELETE_RULE = 0
ADD_RULE = 1
UPDATE_RULE = 2
GET_DYNAMIC_RULES = 3
PAUSE = 4
START = 5
GET_SAVED_RULES = 6
GET_RULE = 7
REPLACE_SAVED_RULES = 9
GET_FIREWALL_STATE = 10
ENABLE_PROTECTION = 12


def module_settings(original_dir, overrides):
    settings = {key.strip(): value.strip()
                for key, value in (line.split("=", 1)
                                   for line in (original_dir / "module.conf").read_text().splitlines()
                                   if "=" in line and not line.lstrip().startswith("#"))}
    settings["path_to_ads_drv"] = (original_dir / settings.get("path_to_ads_drv", ".")).resolve()
    settings.update(overrides)
    return settings


def write_policy_database(path, port):
    with contextlib.closing(sqlite3.connect(path)) as db, db:
        db.execute("CREATE TABLE rule (id_rule INTEGER PRIMARY KEY, in_out INTEGER, "
                   "ip_src TEXT, ip_dest TEXT, port_src INTEGER, port_dest INTEGER, "
                   "proto INTEGER, action INTEGER, dest_name TEXT, src_name TEXT)")
        db.execute("INSERT INTO rule VALUES (1,1,'-','-',-1,?,2,0,'-','-')", (port,))


class NetfilterStandTest(unittest.TestCase):
    @staticmethod
    def publication(ring):
        cursor, version, low, high = struct.unpack_from("=IIII", ring)
        return cursor, version, low | high << 32

    def test_big_tcp_length_uses_the_skb_only_for_tcp_offload(self):
        module = pathlib.Path(os.environ.get(
            "KOHMAR_IPV4_TEST_MODULE", pathlib.Path(__file__).with_name("kernel") / "ads_ipv4_test.ko"))
        if not module.is_file():
            self.skipTest("build tests/kernel/ads_ipv4_test.ko for the VM kernel")
        subprocess.run(["insmod", module], check=True)
        self.addCleanup(subprocess.run, ["rmmod", "ads_ipv4_test"], check=True)
        self.assertTrue(pathlib.Path("/sys/module/ads_ipv4_test").is_dir())

    def test_capture_devices_are_private(self):
        for path in (SETUP_DEVICE, RING_DEVICE):
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_capture_can_enable_filtering_only_after_a_policy_is_installed(self):
        with self.configure_module(drop_packets="off") as (controller, work):
            subprocess.run([controller, "start", "--lab"], cwd=work, check=True)
            with self.policy_client() as link, open(SETUP_DEVICE, "wb", buffering=0) as setup:
                with self.assertRaises(OSError) as failure:
                    setup.write(b"drop_packets\n")
                self.assertEqual(failure.exception.errno, errno.ENODATA)
                self.assertEqual(struct.unpack("=IIIII", self.request(link, GET_FIREWALL_STATE))[:3],
                                 (0, 1, 0))
                self.assertEqual(self.request(link, ENABLE_PROTECTION), b"\x00")
                self.assertEqual(self.replace_policy(link, []), b"\x01")
                self.assertEqual(self.request(link, ENABLE_PROTECTION), b"\x01")
                self.assertEqual(struct.unpack("=IIIII", self.request(link, GET_FIREWALL_STATE))[:3],
                                 (1, 1, 1))
                self.assertEqual(self.request(link, PAUSE), b"\x01")
                self.assertEqual(struct.unpack("=IIIII", self.request(link, GET_FIREWALL_STATE))[:3],
                                 (1, 0, 1))
                self.assertEqual(self.request(link, ENABLE_PROTECTION), b"\x01")
                setup.write(b"drop_packets\n")
                self.assertEqual(struct.unpack("=IIIII", self.request(link, GET_FIREWALL_STATE))[:3],
                                 (1, 1, 1))

    def test_monitoring_passes_and_captures_udp_until_protection_resumes(self):
        with self.configure_module(drop_packets="on", policy_database="/run/unused.sqlite") as (controller, work):
            subprocess.run([controller, "start-monitor", "--lab"], cwd=work, check=True)
            with (self.policy_client() as owner, self.policy_client() as other,
                  open(RING_DEVICE, "r+b", buffering=0) as device,
                  mmap.mmap(device.fileno(), RING_SIZE, access=mmap.ACCESS_WRITE) as ring,
                  socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender,
                  socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver):
                receiver.bind(("127.0.0.1", 0))
                receiver.settimeout(.3)
                rule = (7, 1, 0, -1, 0, receiver.getsockname()[1], 2, 0, ANY_SOURCE | ANY_DESTINATION)
                self.assertEqual(self.replace_policy(owner, [rule]), b"\x01")
                self.assertEqual(self.request(other, ENABLE_PROTECTION), b"\x00")
                for index, action in enumerate((None, ENABLE_PROTECTION, PAUSE, ENABLE_PROTECTION)):
                    if action is not None:
                        self.assertEqual(self.request(owner, action), b"\x01")
                    marker = f"mode-switch-{index}".encode()
                    sender.sendto(marker, receiver.getsockname())
                    if action == ENABLE_PROTECTION:
                        with self.assertRaises(socket.timeout):
                            receiver.recv(128)
                    else:
                        self.assertEqual(receiver.recv(128), marker)
                    self.assertTrue(self.contains_packet(ring, marker))
                self.assertEqual(self.list_rules(owner, GET_SAVED_RULES), [rule])
                stats = dict(line.split() for line in pathlib.Path("/proc/ads_drv").read_text().splitlines()
                             if line.startswith("traffic_"))
                self.assertGreaterEqual(int(stats["traffic_in_packets"]), 4)
                self.assertGreaterEqual(int(stats["traffic_out_packets"]), 4)
                self.assertGreaterEqual(int(stats["traffic_out_bytes"]), 4 * len(marker))
                self.assertGreaterEqual(int(stats["traffic_allowed"]), 2)
                self.assertEqual(int(stats["traffic_blocked"]), 2)
                for network, disabled, drops in [(0x7f000000, False, True), (0x7f000000, True, False),
                                                 (0x7f000100, False, False)]:
                    flags = ANY_DESTINATION | (8 << 8) | (int(disabled) << 24)
                    subnet = (7, 1, network, -1, 0, receiver.getsockname()[1], 2, 0, flags)
                    self.assertEqual(self.replace_policy(owner, [subnet]), b"\x01")
                    sender.sendto(marker, receiver.getsockname())
                    if drops:
                        with self.assertRaises(socket.timeout):
                            receiver.recv(128)
                    else:
                        self.assertEqual(receiver.recv(128), marker)

    def test_removed_interface_is_reported_as_inactive(self):
        interface = "adscheck0"
        command = subprocess.run(["ip", "link", "add", interface, "type", "dummy"], capture_output=True)
        if command.returncode:
            self.skipTest("the test VM does not provide dummy interfaces")
        try:
            with self.configure_module(iface=interface) as (controller, work):
                subprocess.run([controller, "start", "--lab"], cwd=work, check=True)
                with self.policy_client() as link:
                    self.assertEqual(struct.unpack("=IIIII", self.request(link, GET_FIREWALL_STATE))[-1], 1)
                    subprocess.run(["ip", "link", "delete", interface], check=True)
                    self.assertEqual(struct.unpack("=IIIII", self.request(link, GET_FIREWALL_STATE))[-1], 0)
        finally:
            if pathlib.Path("/sys/class/net", interface).exists():
                subprocess.run(["ip", "link", "delete", interface], check=True)

    def test_driver_reports_geometry_and_rejects_a_second_reader_or_mapping(self):
        device = os.open(RING_DEVICE, os.O_RDWR | os.O_CLOEXEC)
        try:
            version, size = struct.unpack("=II", os.read(device, 8))
            self.assertEqual(version, RING_VERSION)
            self.assertEqual(size, RING_SIZE)
            self.assertEqual(size % mmap.PAGESIZE, 0)
            with mmap.mmap(device, size, access=mmap.ACCESS_WRITE):
                with self.assertRaises(OSError) as error:
                    mmap.mmap(device, size, access=mmap.ACCESS_WRITE).close()
                self.assertEqual(error.exception.errno, errno.EBUSY)
                sections = pathlib.Path("/proc/self/smaps").read_text().split("VmFlags:")
                mapping = next(i for i, section in enumerate(sections) if RING_DEVICE in section)
                vm_flags = sections[mapping + 1].splitlines()[0].split()
                self.assertTrue({"dc", "dd", "de"} <= set(vm_flags))
                with self.assertRaises(OSError) as error:
                    os.close(os.open(RING_DEVICE, os.O_RDWR))
                self.assertEqual(error.exception.errno, errno.EBUSY)
            with mmap.mmap(device, size, access=mmap.ACCESS_WRITE):
                pass
        finally:
            os.close(device)

    def test_small_ring_request_reserves_at_least_one_native_page(self):
        with self.configure_module(sniffer_memory_map_size=2 * FRAME_SIZE) as (controller, work):
            subprocess.run([controller, "start", "--lab"], cwd=work, check=True)
            with open(RING_DEVICE, "r+b", buffering=0) as device:
                version, size = struct.unpack("=II", device.read(8))
                self.assertEqual(version, RING_VERSION)
                self.assertEqual(size, max(2 * FRAME_SIZE, mmap.PAGESIZE))
                with mmap.mmap(device.fileno(), size, access=mmap.ACCESS_WRITE):
                    pass

    def test_releasing_a_reader_recovers_its_reserved_slot(self):
        with (open(RING_DEVICE, "r+b", buffering=0) as device,
              mmap.mmap(device.fileno(), RING_SIZE, access=mmap.ACCESS_WRITE) as ring):
            for i in range(RING_SIZE // FRAME_SIZE - 1):
                self.deliver_udp(f"slot-{i}".encode())
            cursor, = struct.unpack_from("=I", ring)
            next_slot = cursor % (RING_SIZE // FRAME_SIZE - 1) + 1
            self.assertEqual(struct.unpack_from("=i", ring, next_slot * FRAME_SIZE), (1,))
            # Simulate a reader leaving its current slot reserved on close.
            struct.pack_into("=i", ring, next_slot * FRAME_SIZE, 2)
        with (open(RING_DEVICE, "r+b", buffering=0) as device,
              mmap.mmap(device.fileno(), RING_SIZE, access=mmap.ACCESS_WRITE) as ring):
            marker = b"capture-resumed-after-reader-close"
            self.deliver_udp(marker)
            self.assertTrue(self.contains_packet(ring, marker))

    def test_local_both_observes_loopback_once_and_reports_both_priorities(self):
        with self.configure_module(target="local_both", priority="first") as (controller, work):
            subprocess.run([controller, "start", "--lab"], cwd=work, check=True)
            params = pathlib.Path("/sys/module/ads_netfilter/parameters")
            inbound = int((params / "active_priority").read_text())
            outbound = int((params / "active_output_priority").read_text())
            self.assertLess(inbound, outbound)
            self.assertGreater(outbound, -400)
            with (open(RING_DEVICE, "r+b", buffering=0) as device,
                  mmap.mmap(device.fileno(), RING_SIZE, access=mmap.ACCESS_WRITE) as ring):
                previous, = struct.unpack_from("=Q", ring, 8)
                self.deliver_udp(b"one-loopback-observation")
                current, = struct.unpack_from("=Q", ring, 8)
                self.assertEqual(current, previous + 1)

    def test_segmented_udp_is_observed_as_individual_datagrams(self):
        with (open(RING_DEVICE, "r+b", buffering=0) as device,
              mmap.mmap(device.fileno(), RING_SIZE, access=mmap.ACCESS_WRITE) as ring,
              socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender,
              socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver):
            receiver.bind(("127.0.0.1", 0))
            receiver.settimeout(1)
            segments = [(f"fixture-segment-{i}".encode()).ljust(256, b".") for i in range(3)]
            before, = struct.unpack_from("=Q", ring, 8)
            data = b"".join(segments)
            sent = sender.sendmsg([data], [(socket.IPPROTO_UDP, 103, struct.pack("=H", 256))],
                                  0, receiver.getsockname())
            self.assertEqual(sent, len(data))
            self.assertEqual([receiver.recv(512) for _ in segments], segments)
            after, = struct.unpack_from("=Q", ring, 8)
            self.assertEqual(after - before, len(segments))
            for offset in range(FRAME_SIZE, RING_SIZE, FRAME_SIZE):
                wire, direction = struct.unpack_from("=II", ring, offset + FRAME_SIZE - CAPTURE_INFO_SIZE)
                self.assertEqual((wire, direction), (256 + 28, 2))
                self.assertIn(ring[offset + 8 + 28:offset + 8 + wire], segments)

    def test_filter_and_capture_counters_use_the_same_units_for_segmented_udp(self):
        stats = pathlib.Path("/proc/ads_drv")

        def counts():
            return tuple(int(line.split()[-2]) for line in stats.read_text().splitlines()[:2])

        with (self.policy_client() as link, open(SETUP_DEVICE, "wb", buffering=0) as setup,
              socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender,
              socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver):
            receiver.bind(("127.0.0.1", 0))
            receiver.settimeout(.2)
            self.enable_filtering(setup)
            deny = (-25, 2, 0, 0, -1, receiver.getsockname()[1], 2, 0)
            try:
                self.assertEqual(self.request(link, ADD_RULE, deny, ANY_SOURCE | ANY_DESTINATION), b"\x01")
                captured, dropped = counts()
                try:
                    sender.sendmsg([b"." * 768], [(socket.IPPROTO_UDP, 103, struct.pack("=H", 256))],
                                   0, receiver.getsockname())
                except PermissionError:
                    pass
                with self.assertRaises(socket.timeout):
                    receiver.recv(512)
                self.assertEqual(counts(), (captured + 3, dropped + 3))
                self.assertEqual(self.list_rules(link, GET_DYNAMIC_RULES, counters=True)[0][-1], 3)
            finally:
                setup.write(b"pass_packets\n")

    def test_capture_open_requires_network_admin_capability(self):
        # Drop just CAP_NET_ADMIN in a child that retains the owner's file permissions.
        pid = os.fork()
        if pid == 0:
            class Header(ctypes.Structure):
                _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]
            class Caps(ctypes.Structure):
                _fields_ = [(name, ctypes.c_uint32) for name in ("effective", "permitted", "inheritable")]
            libc = ctypes.CDLL(None)
            hdr, caps = Header(0x20080522, 0), (Caps * 2)()
            if libc.capget(ctypes.byref(hdr), caps) != 0:
                os._exit(2)
            caps[0].effective &= ~(1 << 12)
            if libc.capset(ctypes.byref(hdr), caps) != 0:
                os._exit(3)
            try:
                os.close(os.open(RING_DEVICE, os.O_RDWR))
            except OSError as err:
                os._exit(0 if err.errno == errno.EPERM else 4)
            os._exit(1)
        self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), 0)

    def test_rule_reads_require_network_admin_for_both_policy_lists(self):
        with self.policy_client() as link:
            self.family = self.family_id(link)
        pid = os.fork()
        if pid == 0:
            class Header(ctypes.Structure):
                _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]
            class Caps(ctypes.Structure):
                _fields_ = [(name, ctypes.c_uint32) for name in ("effective", "permitted", "inheritable")]
            libc = ctypes.CDLL(None)
            hdr, caps = Header(0x20080522, 0), (Caps * 2)()
            if libc.capget(ctypes.byref(hdr), caps) != 0:
                os._exit(2)
            caps[0].effective &= ~(1 << 12)
            if libc.capset(ctypes.byref(hdr), caps) != 0:
                os._exit(3)
            with self.policy_client() as client:
                for action in (GET_SAVED_RULES, GET_DYNAMIC_RULES):
                    try:
                        self.request(client, action)
                    except OSError as err:
                        if err.errno == errno.EPERM:
                            continue
                    os._exit(4)
            os._exit(0)
        self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), 0)

    def test_large_datagram_preserves_wire_length_and_capture_direction(self):
        marker = b"large-datagram-fixture"
        payload = marker + bytes(2300)
        with (open(RING_DEVICE, "r+b", buffering=0) as device,
              mmap.mmap(device.fileno(), RING_SIZE, access=mmap.ACCESS_WRITE) as ring):
            self.deliver_udp(payload)
            observations = []
            for offset in range(FRAME_SIZE, RING_SIZE, FRAME_SIZE):
                ready, captured = struct.unpack_from("=ii", ring, offset)
                if ready == 1 and marker in ring[offset + 8:offset + 8 + captured]:
                    wire, direction = struct.unpack_from("=II", ring, offset + FRAME_SIZE - CAPTURE_INFO_SIZE)
                    observations.append((captured, wire, direction))
            self.assertTrue(observations)
            for captured, wire, direction in observations:
                self.assertEqual((captured, wire), (2000, len(payload) + 28))
                self.assertIn(direction, (1, 2))

    def module_directory(self):
        default = (pathlib.Path.cwd() if pathlib.Path("ads_drvctl").exists()
                   else pathlib.Path(__file__).resolve().parents[1] / "drvctl")
        return pathlib.Path(os.environ.get("KOHMAR_DRVCTL_DIR", default)).resolve()

    @contextlib.contextmanager
    def configure_module(self, **overrides):
        # The suite owns the module in a disposable VM and restores it for the receiver tests.
        original_dir = self.module_directory()
        controller = original_dir / "ads_drvctl"
        settings = module_settings(original_dir, overrides)
        with tempfile.TemporaryDirectory() as work:
            pathlib.Path(work, "module.conf").write_text(
                "".join(f"{key}={value}\n" for key, value in settings.items()))
            subprocess.run([controller, "stop", "--lab"], cwd=original_dir, check=True)
            try:
                yield controller, work
            finally:
                if pathlib.Path("/sys/module/ads_netfilter").exists():
                    subprocess.run([controller, "stop", "--lab"], cwd=work, check=True)
                subprocess.run([controller, "start", "--lab"], cwd=original_dir, check=True)

    def test_configured_hook_and_priority_control_actual_capture(self):
        with self.configure_module(target="local_out", priority="filter") as (controller, work):
            subprocess.run([controller, "start", "--lab"], cwd=work, check=True)
            priority = pathlib.Path("/sys/module/ads_netfilter/parameters/active_priority")
            self.assertEqual(int(priority.read_text()), 0)
            with (open(RING_DEVICE, "r+b", buffering=0) as device,
                  mmap.mmap(device.fileno(), RING_SIZE, access=mmap.ACCESS_WRITE) as ring):
                marker = b"single-output-hook"
                self.deliver_udp(marker)
                frames = [offset for offset in range(FRAME_SIZE, RING_SIZE, FRAME_SIZE)
                          if marker in ring[offset+8:offset+2008]]
                self.assertEqual(len(frames), 1)
                self.assertEqual(struct.unpack_from("=I", ring, frames[0] + FRAME_SIZE - CAPTURE_INFO_SIZE + 4), (2,))

    def test_missing_interface_fails_start_and_removes_created_devices(self):
        with self.configure_module(iface="adsabsent0") as (controller, work):
            result = subprocess.run([controller, "start", "--lab"], cwd=work, capture_output=True, text=True,
                                    env=os.environ | {"LC_ALL": "C"})
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("No such device", result.stderr)
            for path in ("/sys/module/ads_netfilter", SETUP_DEVICE, RING_DEVICE):
                self.assertFalse(pathlib.Path(path).exists())

    def test_renaming_the_configured_interface_preserves_capture(self):
        renamed = "ads-fixture-lo"
        subprocess.run(["ip", "link", "set", "lo", "down"], check=True)
        name = "lo"
        try:
            subprocess.run(["ip", "link", "set", name, "name", renamed], check=True)
            name = renamed
            subprocess.run(["ip", "link", "set", name, "up"], check=True)
            with (open(RING_DEVICE, "r+b", buffering=0) as device,
                  mmap.mmap(device.fileno(), RING_SIZE, access=mmap.ACCESS_WRITE) as ring):
                marker = b"observation-after-interface-rename"
                self.deliver_udp(marker)
                self.assertTrue(self.contains_packet(ring, marker))
        finally:
            if name != "lo":
                subprocess.run(["ip", "link", "set", name, "down"], check=True)
                subprocess.run(["ip", "link", "set", name, "name", "lo"], check=True)
            subprocess.run(["ip", "link", "set", "lo", "up"], check=True)

    def test_drop_policy_is_effective_after_drvctl_start_with_capture_off(self):
        with (socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver,
              socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender,
              tempfile.TemporaryDirectory() as state):
            receiver.bind(("127.0.0.1", 0))
            receiver.settimeout(.2)
            database = pathlib.Path(state, "policy.sqlite")
            write_policy_database(database, receiver.getsockname()[1])
            loader = pathlib.Path(os.environ.get("KOHMAR_POLICY_LOADER", self.module_directory() / "ADS"))
            with self.configure_module(drop_packets="on", sniffer="off", policy_database=database,
                                       policy_loader=loader) as (controller, work):
                subprocess.run([controller, "start", "--lab"], cwd=work, check=True)
                self.assertFalse(pathlib.Path(RING_DEVICE).exists())
                sender.sendto(b"blocked using saved policy", receiver.getsockname())
                with self.assertRaises(socket.timeout):
                    receiver.recv(128)
                with self.policy_client() as link:
                    self.assertEqual(self.list_rules(link, GET_SAVED_RULES)[0][0], 1)
                    page = self.request(link, GET_SAVED_RULES)
                    self.assertEqual(LISTED_RULE.unpack_from(page, 12)[-2:], (1, 0))

    def test_installed_controller_keeps_filter_on_rejected_restart_and_removes_devices_on_stop(self):
        original_dir = self.module_directory()
        settings = module_settings(original_dir, {})
        loader = pathlib.Path(os.environ.get("KOHMAR_POLICY_LOADER", original_dir / "ADS"))
        with tempfile.TemporaryDirectory(dir="/run") as state, self.configure_module() as (controller, work):
            root = pathlib.Path(state)
            shutil.copyfile(settings["path_to_ads_drv"] / "ads_netfilter.ko", root / "ads_netfilter.ko")
            shutil.copy2(loader, root / "ADS")
            database = root / "policy.sqlite"
            write_policy_database(database, 31415)
            settings.update(path_to_ads_drv=root, policy_loader=root / "ADS",
                            policy_database=database, drop_packets="on", sniffer="on")
            config = root / "module.conf"
            config.write_text("".join(f"{key}={value}\n" for key, value in settings.items()))

            def assert_applied():
                with self.policy_client() as link:
                    self.family = self.family_id(link)
                    flags = struct.unpack("=IIIII", self.request(link, GET_FIREWALL_STATE))
                    self.assertEqual(flags[:3], (1, 1, 1))
                    self.assertEqual(self.list_rules(link, GET_SAVED_RULES)[0][0], 1)
                self.test_capture_devices_are_private()

            subprocess.run([controller, "start", "--config", config], cwd=work, check=True)
            assert_applied()
            config.chmod(0o666)
            result = subprocess.run([controller, "restart", "--config", config], cwd=work,
                                    capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("Untrusted path", result.stderr)
            assert_applied()
            config.chmod(0o600)
            subprocess.run([controller, "restart", "--config", config], cwd=work, check=True)
            assert_applied()
            subprocess.run([controller, "stop"], cwd=work, check=True)
            for path in ("/sys/module/ads_netfilter", SETUP_DEVICE, RING_DEVICE):
                self.assertFalse(pathlib.Path(path).exists())

    def test_setup_rejects_unrecognized_commands_and_inactive_mime_settings(self):
        with open(SETUP_DEVICE, "wb", buffering=0) as setup:
            for command in (b"unknown\n", b"logging-extra\n", b"mf 1\n", b"mg 1\n"):
                with self.subTest(command=command), self.assertRaises(OSError) as error:
                    setup.write(command)
                self.assertEqual(error.exception.errno, errno.EINVAL)
            self.assertEqual(setup.write(b"nologging\n"), len(b"nologging\n"))

    def test_filtering_still_observes_dropped_packets_and_reports_the_count(self):
        stats = pathlib.Path("/proc/ads_drv")
        def drops():
            return int(next(line.split()[2] for line in stats.read_text().splitlines()
                            if line.startswith("module filtered ")))
        with (self.policy_client() as link,
              open(SETUP_DEVICE, "wb", buffering=0) as setup,
              open(RING_DEVICE, "r+b", buffering=0) as device,
              mmap.mmap(device.fileno(), RING_SIZE, access=mmap.ACCESS_WRITE) as ring,
              socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender,
              socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver):
            self.enable_filtering(setup)
            try:
                receiver.bind(("127.0.0.1", 0))
                receiver.settimeout(.2)
                marker = b"observation-before-deny"
                automatic = (-25, 2, 0, 0, -1, receiver.getsockname()[1], 2, 0)
                self.assertEqual(self.request(link, ADD_RULE, automatic, ANY_SOURCE | ANY_DESTINATION), b"\x01")
                before = drops()
                try:
                    sender.sendto(marker, receiver.getsockname())
                except PermissionError:
                    pass  # LOCAL_OUT NF_DROP can report EPERM to the sending socket.
                with self.assertRaises(socket.timeout):
                    receiver.recv(128)
                self.assertTrue(self.contains_packet(ring, marker))
                self.assertEqual(drops(), before + 1)
            finally:
                setup.write(b"pass_packets\n")

    def test_policy_owner_blocks_competing_database_and_clears_its_automatic_rules(self):
        saved = (7, 1, 0, -1, 0, 33033, 2, 0, ANY_SOURCE | ANY_DESTINATION)
        automatic = (-1, 2, 0, 0, -1, 33034, 2, 0)
        with self.policy_client() as competing:
            with self.policy_client() as owner:
                self.assertEqual(self.replace_policy(owner, [saved]), b"\x01")
                self.assertEqual(self.replace_policy(competing, []), b"\x00")
                self.assertEqual(self.list_rules(competing, GET_SAVED_RULES), [saved])
                self.assertEqual(self.request(owner, ADD_RULE, automatic, ANY_SOURCE | ANY_DESTINATION), b"\x01")
                self.assertEqual(len(self.list_rules(competing, GET_DYNAMIC_RULES)), 1)
            self.assertEqual(self.list_rules(competing, GET_DYNAMIC_RULES), [])
            self.assertEqual(self.list_rules(competing, GET_SAVED_RULES), [saved])
            self.assertEqual(self.replace_policy(competing, []), b"\x01")

    def test_unchanged_rule_counters_survive_snapshot_replacement(self):
        with (self.policy_client() as link, open(SETUP_DEVICE, "wb", buffering=0) as setup,
              socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender,
              socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver):
            receiver.bind(("127.0.0.1", 0))
            receiver.settimeout(1)
            first = (103, 2, 0, -1, 0, receiver.getsockname()[1], 2, 1, ANY_SOURCE | ANY_DESTINATION)
            second = (104,) + first[1:5] + (first[5] ^ 1,) + first[6:]
            self.assertEqual(self.replace_policy(link, [first]), b"\x01")
            setup.write(b"drop_packets\n")
            try:
                sender.sendto(b"one ordinary UDP packet", receiver.getsockname())
                self.assertEqual(receiver.recv(128), b"one ordinary UDP packet")
                self.assertEqual(self.list_rules(link, GET_SAVED_RULES, counters=True), [first + (1,)])
                self.assertEqual(self.replace_policy(link, [first, second]), b"\x01")
                self.assertEqual(self.list_rules(link, GET_SAVED_RULES, counters=True),
                                 [first + (1,), second + (0,)])
                self.assertEqual(self.replace_policy(link, [first[:7] + (0, first[8]), second]), b"\x01")
                self.assertEqual([row[-1] for row in self.list_rules(link, GET_SAVED_RULES, counters=True)], [0, 0])
            finally:
                setup.write(b"pass_packets\n")
                self.assertEqual(self.replace_policy(link, []), b"\x01")

    def test_legacy_addition_preserves_the_installed_snapshot_order(self):
        first = (103, 1, 0, -1, 0, 40001, 2, 1, ANY_SOURCE | ANY_DESTINATION)
        second = (102, 1, 0, -1, 0, 40002, 2, 0, ANY_SOURCE | ANY_DESTINATION)
        with self.policy_client() as loader:
            self.assertEqual(self.replace_policy(loader, [first, second]), b"\x01")
        with self.policy_client() as link:
            added = (101, 1, 0, 0, -1, 40001, 2, 0)
            try:
                self.assertEqual(self.request(link, ADD_RULE, added, ANY_SOURCE | ANY_DESTINATION), b"\x01")
                self.assertEqual([row[0] for row in self.list_rules(link, GET_SAVED_RULES)], [103, 102, 101])
            finally:
                self.assertEqual(self.replace_policy(link, []), b"\x01")

    def test_rejected_policy_replacement_preserves_every_previous_rule(self):
        first = (103, 1, 0, -1, 0, 40001, 2, 1, ANY_SOURCE | ANY_DESTINATION)
        second = (104, 1, 0, -1, 0, 40002, 2, 0, ANY_SOURCE | ANY_DESTINATION)
        with self.policy_client() as link:
            self.assertEqual(self.replace_policy(link, [first, second]), b"\x01")
            try:
                self.assertEqual(self.replace_policy(link, [second, first[:5] + (65536,) + first[6:]]), b"\x00")
                self.assertEqual(self.list_rules(link, GET_SAVED_RULES), [first, second])
            finally:
                self.assertEqual(self.replace_policy(link, []), b"\x01")

    def test_policy_retry_keeps_page_generation_and_replacement_invalidates_it(self):
        flags = ANY_SOURCE | ANY_DESTINATION
        rules = [(i, 2, 0, -1, 0, 33000 + i, 2, 1, flags)
                 for i in range(RULE_PAGE_SIZE + 1, 0, -1)]
        with self.policy_client() as link:
            self.assertEqual(self.replace_policy(link, rules), b"\x01")
            try:
                first = self.request(link, GET_SAVED_RULES)
                generation, following, count = struct.unpack_from("=III", first)
                self.assertGreater(generation, 0)
                self.assertEqual((following, count), (RULE_PAGE_SIZE, RULE_PAGE_SIZE))
                self.assertEqual(self.replace_policy(link, rules), b"\x01")
                self.assertEqual(self.request(link, GET_SAVED_RULES, generation=generation), first)
                self.assertEqual(self.list_rules(link, GET_SAVED_RULES), rules)

                self.assertEqual(self.replace_policy(link, list(reversed(rules))), b"\x01")
                self.assertEqual(self.request(link, GET_SAVED_RULES, offset=following,
                                              generation=generation), bytes(12))
                self.assertEqual(self.list_rules(link, GET_SAVED_RULES), list(reversed(rules)))
            finally:
                self.assertEqual(self.replace_policy(link, []), b"\x01")

    def test_pre_routing_reassembles_fragmented_udp_before_capture_and_port_matching(self):
        mtu_path = pathlib.Path("/sys/class/net/lo/mtu")
        mtu = mtu_path.read_text().strip()
        with self.configure_module(target="pre_routing", priority="first") as (controller, work):
            subprocess.run(["ip", "link", "set", "lo", "mtu", "600"], check=True)
            try:
                subprocess.run([controller, "start", "--lab"], cwd=work, check=True)
                priority = pathlib.Path("/sys/module/ads_netfilter/parameters/active_priority")
                self.assertGreater(int(priority.read_text()), -400)
                with (open(RING_DEVICE, "r+b", buffering=0) as device,
                      mmap.mmap(device.fileno(), RING_SIZE, access=mmap.ACCESS_WRITE) as ring,
                      socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender,
                      socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver,
                      socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_GENERIC) as link,
                      open(SETUP_DEVICE, "wb", buffering=0) as setup):
                    # On the small loopback MTU the normal UDP socket fragments this message.
                    sender.setsockopt(socket.IPPROTO_IP, 10, 0)  # IP_MTU_DISCOVER, IP_PMTUDISC_DONT
                    receiver.bind(("127.0.0.1", 0))
                    receiver.settimeout(.3)
                    endpoint = receiver.getsockname()
                    link.bind((0, 0))
                    link.settimeout(2)
                    datagram = b"fragmented UDP datagram" * 100
                    sender.sendto(datagram, endpoint)
                    self.assertEqual(receiver.recv(len(datagram) + 1), datagram)
                    # A complete IPv4 datagram has one capture publication with its original length.
                    self.assertEqual(self.publication(ring), (1, RING_VERSION, 1))
                    self.assertEqual(struct.unpack_from("=II", ring, 2 * FRAME_SIZE - CAPTURE_INFO_SIZE),
                                     (len(datagram) + 28, 1))
                    self.enable_filtering(setup)
                    deny = (-12, 1, 0, 0, -1, endpoint[1], 2, 0)
                    self.assertEqual(self.request(link, ADD_RULE, deny, ANY_SOURCE | ANY_DESTINATION), b"\x01")
                    sender.sendto(datagram, endpoint)
                    with self.assertRaises(socket.timeout):
                        receiver.recv(len(datagram) + 1)
                    self.assertEqual(self.publication(ring)[2], 2)
            finally:
                subprocess.run(["ip", "link", "set", "lo", "mtu", mtu], check=True)

    def test_setup_device_and_empty_dynamic_rule_list(self):
        self.assertTrue(pathlib.Path("/sys/module/ads_netfilter").is_dir())
        setup_major = next(int(line.split()[0]) for line in pathlib.Path("/proc/devices").read_text().splitlines()
                           if line.split()[-1:] == ["ads_sniffer"])
        device = os.stat(SETUP_DEVICE)
        self.assertTrue(stat.S_ISCHR(device.st_mode))
        self.assertEqual((os.major(device.st_rdev), os.minor(device.st_rdev)), (setup_major, 0))
        with open(SETUP_DEVICE, "rb", buffering=0) as setup:
            self.assertEqual(setup.read(1), b"")

        with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_GENERIC) as link:
            link.bind((0, 0))
            link.settimeout(2)
            try:
                self.assertEqual(self.list_rules(link, GET_DYNAMIC_RULES), [])
                self.assertEqual(self.request(link, PAUSE), b"\x01")
            finally:
                self.assertEqual(self.request(link, START), b"\x01")

    def generic_request(self, link, family, command, version, kind, payload, extra=None):
        self.sequence = getattr(self, "sequence", 0) + 1
        attr_length = 4 + len(payload)
        data = (struct.pack("=BBHHH", command, version, 0, attr_length, kind) + payload
                + bytes(-attr_length % 4))
        if extra is not None:
            size = 4 + len(extra)
            data += struct.pack("=HH", size, ADS_RULES) + extra + bytes(-size % 4)
        length = 16 + len(data)
        header = struct.pack("=IHHII", length, family, NLM_F_REQUEST, self.sequence, 0)
        self.assertEqual(link.sendto(header + data, (0, 0)), length)
        response, address = link.recvfrom(8192)
        self.assertEqual(address, (0, 0))
        length, message_type, _, sequence, _ = struct.unpack_from("=IHHII", response)
        self.assertEqual(sequence, self.sequence)
        self.assertLessEqual(length, len(response))
        if message_type == NLMSG_ERROR:
            error, = struct.unpack_from("=i", response, 16)
            raise OSError(-error, os.strerror(-error))
        self.assertEqual(message_type, family)
        attributes = {}
        offset = 20
        while offset < length:
            attr_length, kind = struct.unpack_from("=HH", response, offset)
            self.assertGreaterEqual(attr_length, 4)
            self.assertLessEqual(offset + attr_length, length)
            attributes[kind & 0x3fff] = response[offset + 4:offset + attr_length]
            offset += (attr_length + 3) & ~3
        return attributes

    def family_id(self, link):
        id_bytes = self.generic_request(link, GENL_ID_CTRL, CTRL_CMD_GETFAMILY, 1,
                                        CTRL_ATTR_FAMILY_NAME, ADS_FAMILY_NAME)[CTRL_ATTR_FAMILY_ID]
        return struct.unpack("=H", id_bytes)[0]

    def request(self, link, action, rule=(0,) * 8, flags=0, offset=0, generation=0, extra=None):
        if not hasattr(self, "family"):
            self.family = self.family_id(link)
        command = struct.pack("=iiIIIiiIIIII", action, *rule, flags, offset, generation)
        return self.generic_request(link, self.family, ADS_REQUEST, ADS_VERSION, ADS_COMMAND, command, extra)[ADS_REPLY]

    def policy_client(self):
        link = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_GENERIC)
        link.bind((0, 0))
        link.settimeout(2)
        return link

    def replace_policy(self, link, rules):
        return self.request(link, REPLACE_SAVED_RULES, extra=b"".join(RULE.pack(*rule) for rule in rules))

    def enable_filtering(self, setup):
        # A capture-only startup has no saved policy. Load an explicit empty
        # policy in the fixture before exercising temporary rule changes.
        with self.policy_client() as loader:
            configured, enabled, ready, owner, hooks = struct.unpack("=IIIII", self.request(loader, GET_FIREWALL_STATE))
            if not ready:
                self.assertEqual(self.replace_policy(loader, []), b"\x01")
        setup.write(b"drop_packets\n")

    def list_rules(self, link, action, counters=False):
        generation = 0
        offset = 0
        rows = []
        while True:
            page = self.request(link, action, offset=offset, generation=generation)
            current, following, count = struct.unpack_from("=III", page)
            self.assertTrue(current and (not offset or generation == current))
            self.assertLessEqual(count, RULE_PAGE_SIZE)
            self.assertEqual(len(page), 12 + count * LISTED_RULE.size)
            for row in LISTED_RULE.iter_unpack(page[12:]):
                rows.append(row[:9] + (row[9] | row[10] << 32,) if counters else row[:9])
            if not following:
                return rows
            self.assertEqual(following, offset + count)
            offset, generation = following, current

    def test_rule_edit_preserves_identity_and_changes_the_packet_verdict(self):
        rule_id = -17
        localhost = int.from_bytes(socket.inet_aton("127.0.0.1"), "big")
        loopback = ("127.0.0.1", 0)
        with (socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_GENERIC) as link,
              socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver,
              socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender,
              open(SETUP_DEVICE, "wb", buffering=0) as setup):
            link.bind((0, 0))
            link.settimeout(2)
            receiver.bind(loopback)
            receiver.settimeout(.2)
            endpoint = receiver.getsockname()
            rule = (rule_id, 1, localhost, localhost, -1, endpoint[1], 2, 0)
            try:
                self.enable_filtering(setup)
                self.assertEqual(self.request(link, ADD_RULE, rule), b"\x01")
                sender.sendto(b"before edit", endpoint)
                with self.assertRaises(socket.timeout):
                    receiver.recv(64)

                self.assertEqual(self.request(link, UPDATE_RULE, rule[:-1] + (1,)), b"\x01")
                self.assertEqual(self.list_rules(link, GET_DYNAMIC_RULES),
                                 [(rule_id, 1, localhost, -1, localhost, endpoint[1], 2, 1, 0)])
                sender.sendto(b"after edit", endpoint)
                self.assertEqual(receiver.recv(64), b"after edit")

                self.assertEqual(self.request(link, DELETE_RULE, (rule_id,) + (0,) * 7), b"\x01")
                self.assertEqual(self.list_rules(link, GET_DYNAMIC_RULES), [])
            finally:
                setup.write(b"pass_packets\n")
                self.request(link, DELETE_RULE, (rule_id,) + (0,) * 7)

    def test_saved_rule_precedence_survives_reverse_registration(self):
        with (socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_GENERIC) as link,
              socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver,
              socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender,
              open(SETUP_DEVICE, "wb", buffering=0) as setup):
            link.bind((0, 0))
            link.settimeout(2)
            receiver.bind(("127.0.0.1", 0))
            receiver.settimeout(1)
            endpoint = receiver.getsockname()
            localhost = int.from_bytes(socket.inet_aton(endpoint[0]), "big")
            allow = (101, 1, localhost, localhost, -1, endpoint[1], 2, 1)
            deny = (102,) + allow[1:-1] + (0,)
            self.enable_filtering(setup)
            try:
                for order in ((allow, deny), (deny, allow)):
                    for rule in order:
                        self.assertEqual(self.request(link, ADD_RULE, rule), b"\x01")
                    self.assertEqual([rule[0] for rule in self.list_rules(link, GET_SAVED_RULES)],
                                     [101, 102])
                    sender.sendto(b"allowed by first saved rule", endpoint)
                    self.assertEqual(receiver.recv(64), b"allowed by first saved rule")
                    for rule in order:
                        self.assertEqual(self.request(link, DELETE_RULE, rule), b"\x01")
            finally:
                setup.write(b"pass_packets\n")
                for rule in (allow, deny):
                    self.request(link, DELETE_RULE, rule)

    def test_literal_zero_address_limits_the_verdict_while_any_matches(self):
        with (socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_GENERIC) as link,
              socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver,
              socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender,
              open(SETUP_DEVICE, "wb", buffering=0) as setup):
            link.bind((0, 0))
            link.settimeout(2)
            receiver.bind(("127.0.0.1", 0))
            receiver.settimeout(.3)
            endpoint = receiver.getsockname()
            rule = (-23, 1, 0, 0x7f000001, -1, endpoint[1], 2, 0)
            self.enable_filtering(setup)
            try:
                self.assertEqual(self.request(link, ADD_RULE, rule), b"\x01")
                sender.sendto(b"ordinary loopback datagram", endpoint)
                self.assertEqual(receiver.recv(64), b"ordinary loopback datagram")
                self.assertEqual(self.request(link, UPDATE_RULE, rule, ANY_SOURCE), b"\x01")
                sender.sendto(b"ordinary loopback datagram", endpoint)
                with self.assertRaises(socket.timeout):
                    receiver.recv(64)
            finally:
                setup.write(b"pass_packets\n")
                self.request(link, DELETE_RULE, rule)

    def test_icmp_rules_reject_port_constraints(self):
        with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_GENERIC) as link:
            link.bind((0, 0))
            link.settimeout(2)
            policy = (-24, 1, 0, 0, -1, -1, 3, 0)
            flags = ANY_SOURCE | ANY_DESTINATION
            try:
                self.assertEqual(self.request(link, ADD_RULE, policy[:4] + (80,) + policy[5:], flags), b"\x00")
                self.assertEqual(self.request(link, ADD_RULE, policy), b"\x01")
                self.assertEqual(self.request(link, UPDATE_RULE, policy[:5] + (80,) + policy[6:], flags),
                                 b"\x00")
                self.assertEqual(self.list_rules(link, GET_DYNAMIC_RULES)[0][3:6:2], (-1, -1))
            finally:
                self.request(link, DELETE_RULE, policy)

    def test_large_rule_list_is_complete_with_a_small_receive_buffer(self):
        with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_GENERIC) as link:
            link.bind((0, 0))
            link.settimeout(2)
            link.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            policies = [(-i, 1, 0, 0, -1, 1024 + i, 2, 0) for i in range(1, 257)]
            installed = []
            try:
                for policy in policies:
                    self.assertEqual(self.request(link, ADD_RULE, policy, ANY_SOURCE | ANY_DESTINATION), b"\x01")
                    installed.append(policy)
                self.assertEqual([row[0] for row in self.list_rules(link, GET_DYNAMIC_RULES)],
                                 [policy[0] for policy in policies])
                self.assertEqual(self.request(link, ADD_RULE, (-257, 1, 0, 0, -1, 4096, 2, 0),
                                              ANY_SOURCE | ANY_DESTINATION), b"\x00")
            finally:
                for policy in installed:
                    self.request(link, DELETE_RULE, policy)

    def test_netlink_unregisters_during_rule_reads_and_accepts_requests_after_reload(self):
        original_dir = self.module_directory()
        controller = original_dir / "ads_drvctl"
        reading = threading.Event()
        unregistered = threading.Event()
        stop = threading.Event()
        errors = []

        def read_rules():
            client = NetfilterStandTest()
            try:
                with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_GENERIC) as link:
                    link.bind((0, 0))
                    link.settimeout(2)
                    while not stop.is_set():
                        self.assertEqual(client.list_rules(link, GET_DYNAMIC_RULES), [])
                        reading.set()
            except OSError as error:
                if error.errno in (errno.ENOENT, errno.EOPNOTSUPP):
                    unregistered.set()
                else:
                    errors.append(error)
            except (AssertionError, KeyError) as error:
                errors.append(error)

        worker = threading.Thread(target=read_rules)
        worker.start()
        try:
            self.assertTrue(reading.wait(2))
            subprocess.run([controller, "stop", "--lab"], cwd=original_dir, check=True)
            self.assertTrue(unregistered.wait(2), errors)
            with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_GENERIC) as link:
                link.bind((0, 0))
                link.settimeout(2)
                with self.assertRaises(OSError) as error:
                    self.family_id(link)
                self.assertEqual(error.exception.errno, errno.ENOENT)
        finally:
            stop.set()
            worker.join(3)
            if not pathlib.Path("/sys/module/ads_netfilter").exists():
                subprocess.run([controller, "start", "--lab"], cwd=original_dir, check=True)
        self.assertFalse(worker.is_alive())
        self.assertFalse(errors)
        with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_GENERIC) as link:
            link.bind((0, 0))
            link.settimeout(2)
            self.assertEqual(self.list_rules(link, GET_DYNAMIC_RULES), [])

    def test_rules_can_change_while_loopback_packets_are_captured(self):
        rule_id = -18
        localhost = int.from_bytes(socket.inet_aton("127.0.0.1"), "big")
        stop = threading.Event()
        started = threading.Event()
        errors = []
        with (socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_GENERIC) as link,
              socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender,
              socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver,
              open(SETUP_DEVICE, "wb", buffering=0) as setup):
            link.bind((0, 0))
            link.settimeout(2)
            receiver.bind(("127.0.0.1", 0))
            endpoint = receiver.getsockname()
            rule = (rule_id, 1, localhost, localhost, -1, endpoint[1], 2, 1)
            deletion = (rule_id,) + (0,) * 7

            def send_packets():
                try:
                    while not stop.is_set():
                        sender.sendto(b"loopback fixture", endpoint)
                        started.set()
                        stop.wait(.001)
                except OSError as error:
                    errors.append(error)

            traffic = threading.Thread(target=send_packets)
            self.enable_filtering(setup)
            traffic.start()
            try:
                self.assertTrue(started.wait(2))
                for _ in range(32):
                    self.assertEqual(self.request(link, ADD_RULE, rule), b"\x01")
                    self.assertEqual(self.request(link, UPDATE_RULE, rule[:-1] + (0,)), b"\x01")
                    self.assertEqual(self.request(link, DELETE_RULE, deletion), b"\x01")
                self.assertEqual(self.list_rules(link, GET_DYNAMIC_RULES), [])
            finally:
                stop.set()
                traffic.join(2)
                setup.write(b"pass_packets\n")
                self.request(link, DELETE_RULE, deletion)
            self.assertFalse(traffic.is_alive())
            self.assertFalse(errors)

    def test_mapped_ring_captures_udp_sent_over_loopback(self):
        marker = b"kohmar-netfilter-loopback-fixture"
        with open(RING_DEVICE, "r+b", buffering=0) as device:
            with self.assertRaises(OSError) as error:
                mmap.mmap(device.fileno(), RING_SIZE, offset=mmap.PAGESIZE)
            self.assertEqual(error.exception.errno, errno.EINVAL)
            with self.assertRaises(OSError) as error:
                mmap.mmap(device.fileno(), RING_SIZE + mmap.PAGESIZE)
            self.assertEqual(error.exception.errno, errno.EINVAL)
            with mmap.mmap(device.fileno(), RING_SIZE, access=mmap.ACCESS_WRITE) as ring:
                self.deliver_udp(marker)
                for _ in range(100):
                    cursor, = struct.unpack_from("@i", ring)
                    if 0 < cursor < RING_SIZE // FRAME_SIZE and self.contains_packet(ring, marker):
                        return
                    time.sleep(.01)
        self.fail("the mapped ring did not contain the loopback packet")

    def test_capture_cursor_wraps_and_new_packets_remain_readable(self):
        cursors = []
        sequences = []
        with (open(RING_DEVICE, "r+b", buffering=0) as device,
              mmap.mmap(device.fileno(), RING_SIZE, access=mmap.ACCESS_WRITE) as ring):
            for slot in range(2 * (RING_SIZE // FRAME_SIZE - 1)):
                marker = f"kohmar-ring-wrap-fixture-{slot}".encode()
                self.deliver_udp(marker)
                cursor, version, sequence = self.publication(ring)
                self.assertIn(cursor, range(1, RING_SIZE // FRAME_SIZE))
                self.assertEqual(version, RING_VERSION)
                self.assertEqual(struct.unpack_from("=Q", ring, (cursor + 1) * FRAME_SIZE - CAPTURE_INFO_SIZE - 8),
                                 (sequence,))
                self.assertTrue(self.contains_packet(ring, marker))
                cursors.append(cursor)
                sequences.append(sequence)

        self.assertTrue(any(after < before for before, after in zip(cursors, cursors[1:])),
                        f"packet cursor never wrapped: {cursors}")
        self.assertTrue(all(after > before for before, after in zip(sequences, sequences[1:])), sequences)

    def test_minimum_packet_size_skips_small_packets_and_still_passes_them(self):
        small = b"kohmar-small-loopback-fixture"
        large = b"kohmar-large-loopback-fixture" * 8
        with (open(SETUP_DEVICE, "wb", buffering=0) as setup,
              open(RING_DEVICE, "r+b", buffering=0) as device,
              mmap.mmap(device.fileno(), RING_SIZE, access=mmap.ACCESS_WRITE) as ring):
            command = b"ms 120\n"
            self.assertEqual(setup.write(command), len(command))
            try:
                dropped_before, = struct.unpack_from("=Q", ring, 16)
                self.deliver_udp(small)
                self.assertEqual(struct.unpack_from("=Q", ring, 16), (dropped_before + 1,))
                self.assertFalse(self.contains_packet(ring, small))
                self.deliver_udp(large)
                self.assertTrue(self.contains_packet(ring, large))
            finally:
                setup.write(b"ms 0\n")

    def deliver_udp(self, marker):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
            receiver.bind(("127.0.0.1", 0))
            receiver.settimeout(2)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                sender.sendto(marker, receiver.getsockname())
            self.assertEqual(receiver.recv(len(marker) + 1), marker)

    def contains_packet(self, ring, marker):
        for offset in range(FRAME_SIZE, RING_SIZE, FRAME_SIZE):
            ready, size = struct.unpack_from("@ii", ring, offset)
            if ready != 1 or size < len(marker) or size > 2000:
                continue
            packet = ring[offset + 8:offset + 8 + size]
            if marker in packet and packet[0] >> 4 == 4 and packet[9] == socket.IPPROTO_UDP:
                return True
        return False


if __name__ == "__main__":
    unittest.main()
