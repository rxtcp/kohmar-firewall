"""Exercise the loaded module on an isolated Linux VM configured for loopback."""

import contextlib
import ctypes
import errno
import mmap
import os
import pathlib
import socket
import stat
import subprocess
import tempfile
import struct
import threading
import time
import unittest

FRAME_SIZE = 2048
RING_SIZE = 8192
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
ANY_SOURCE = 1
ANY_DESTINATION = 2
RULE_PAGE_SIZE = 64
RULE = struct.Struct("=iIIiIiIII")
NLM_F_REQUEST = 1
DELETE_RULE = 0
ADD_RULE = 1
UPDATE_RULE = 2
GET_DYNAMIC_RULES = 3
PAUSE = 4
START = 5
GET_SAVED_RULES = 6
GET_RULE = 7


class NetfilterStandTest(unittest.TestCase):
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
                    wire, direction = struct.unpack_from("=II", ring, offset + FRAME_SIZE - 8)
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
        settings = {key.strip(): value.strip()
                    for key, value in (line.split("=", 1)
                                       for line in (original_dir / "module.conf").read_text().splitlines()
                                       if "=" in line and not line.lstrip().startswith("#"))}
        settings["path_to_ads_drv"] = (original_dir / settings.get("path_to_ads_drv", ".")).resolve()
        settings.update(overrides)
        with tempfile.TemporaryDirectory() as work:
            pathlib.Path(work, "module.conf").write_text(
                "".join(f"{key}={value}\n" for key, value in settings.items()))
            subprocess.run([controller, "stop"], cwd=original_dir, check=True)
            try:
                yield controller, work
            finally:
                if pathlib.Path("/sys/module/ads_netfilter").exists():
                    subprocess.run([controller, "stop"], cwd=work, check=True)
                subprocess.run([controller, "start"], cwd=original_dir, check=True)

    def test_configured_hook_and_priority_control_actual_capture(self):
        with self.configure_module(target="local_out", priority="filter") as (controller, work):
            subprocess.run([controller, "start"], cwd=work, check=True)
            priority = pathlib.Path("/sys/module/ads_netfilter/parameters/active_priority")
            self.assertEqual(int(priority.read_text()), 0)
            with (open(RING_DEVICE, "r+b", buffering=0) as device,
                  mmap.mmap(device.fileno(), RING_SIZE, access=mmap.ACCESS_WRITE) as ring):
                marker = b"single-output-hook"
                self.deliver_udp(marker)
                frames = [offset for offset in range(FRAME_SIZE, RING_SIZE, FRAME_SIZE)
                          if marker in ring[offset+8:offset+2008]]
                self.assertEqual(len(frames), 1)
                self.assertEqual(struct.unpack_from("=I", ring, frames[0]+FRAME_SIZE-4), (2,))

    def test_missing_interface_fails_start_and_removes_created_devices(self):
        with self.configure_module(iface="adsabsent0") as (controller, work):
            result = subprocess.run([controller, "start"], cwd=work, capture_output=True, text=True,
                                    env=os.environ | {"LC_ALL": "C"})
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("No such device", result.stderr)
            for path in ("/sys/module/ads_netfilter", SETUP_DEVICE, RING_DEVICE):
                self.assertFalse(pathlib.Path(path).exists())

    def test_pre_routing_reassembles_fragmented_udp_before_capture_and_port_matching(self):
        mtu_path = pathlib.Path("/sys/class/net/lo/mtu")
        mtu = mtu_path.read_text().strip()
        with self.configure_module(target="pre_routing", priority="first") as (controller, work):
            subprocess.run(["ip", "link", "set", "lo", "mtu", "600"], check=True)
            try:
                subprocess.run([controller, "start"], cwd=work, check=True)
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
                    self.assertEqual(struct.unpack_from("=IIQ", ring), (1, 1, 1))
                    self.assertEqual(struct.unpack_from("=II", ring, 2 * FRAME_SIZE - 8),
                                     (len(datagram) + 28, 1))
                    setup.write(b"drop_packets\n")
                    deny = (-12, 1, 0, 0, -1, endpoint[1], 2, 0)
                    self.assertEqual(self.request(link, ADD_RULE, deny, ANY_SOURCE | ANY_DESTINATION), b"\x01")
                    sender.sendto(datagram, endpoint)
                    with self.assertRaises(socket.timeout):
                        receiver.recv(len(datagram) + 1)
                    self.assertEqual(struct.unpack_from("=Q", ring, 8), (1,))
            finally:
                subprocess.run(["ip", "link", "set", "lo", "mtu", mtu], check=True)

    def test_setup_device_and_empty_dynamic_rule_list(self):
        self.assertTrue(pathlib.Path("/sys/module/ads_netfilter").is_dir())
        self.assertIn("232 ads_sniffer", pathlib.Path("/proc/devices").read_text())
        device = os.stat(SETUP_DEVICE)
        self.assertTrue(stat.S_ISCHR(device.st_mode))
        self.assertEqual((os.major(device.st_rdev), os.minor(device.st_rdev)), (232, 0))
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

    def generic_request(self, link, family, command, version, kind, payload):
        self.sequence = getattr(self, "sequence", 0) + 1
        attr_length = 4 + len(payload)
        data = (struct.pack("=BBHHH", command, version, 0, attr_length, kind) + payload
                + bytes(-attr_length % 4))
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

    def request(self, link, action, rule=(0,) * 8, flags=0, offset=0, generation=0):
        if not hasattr(self, "family"):
            self.family = self.family_id(link)
        command = struct.pack("=iiIIIiiIIIII", action, *rule, flags, offset, generation)
        return self.generic_request(link, self.family, ADS_REQUEST, 1, ADS_COMMAND, command)[ADS_REPLY]

    def list_rules(self, link, action):
        generation = 0
        offset = 0
        rows = []
        while True:
            page = self.request(link, action, offset=offset, generation=generation)
            current, following, count = struct.unpack_from("=III", page)
            self.assertTrue(current and (not offset or generation == current))
            self.assertLessEqual(count, RULE_PAGE_SIZE)
            self.assertEqual(len(page), 12 + count * RULE.size)
            rows.extend(RULE.iter_unpack(page[12:]))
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
                setup.write(b"drop_packets\n")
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
            setup.write(b"drop_packets\n")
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
            setup.write(b"drop_packets\n")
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
            policies = [(-i, 1, 0, 0, -1, 1024 + i, 2, 0) for i in range(1, 400)]
            installed = []
            try:
                for policy in policies:
                    self.assertEqual(self.request(link, ADD_RULE, policy, ANY_SOURCE | ANY_DESTINATION), b"\x01")
                    installed.append(policy)
                self.assertEqual([row[0] for row in self.list_rules(link, GET_DYNAMIC_RULES)],
                                 [policy[0] for policy in policies])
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
            subprocess.run([controller, "stop"], cwd=original_dir, check=True)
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
                subprocess.run([controller, "start"], cwd=original_dir, check=True)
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
            setup.write(b"drop_packets\n")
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
                mmap.mmap(device.fileno(), RING_SIZE // 2)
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
            for slot in range(6):
                marker = f"kohmar-ring-wrap-fixture-{slot}".encode()
                self.deliver_udp(marker)
                cursor, version, sequence = struct.unpack_from("=IIQ", ring)
                self.assertIn(cursor, range(1, RING_SIZE // FRAME_SIZE))
                self.assertEqual(version, 1)
                self.assertEqual(struct.unpack_from("=Q", ring, (cursor + 1) * FRAME_SIZE - 16), (sequence,))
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
                self.deliver_udp(small)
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
