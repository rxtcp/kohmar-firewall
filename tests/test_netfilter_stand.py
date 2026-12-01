"""Exercise the loaded module on an isolated Linux VM configured for loopback."""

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
NETLINK_USERSOCK = 2
NLMSG_DONE = 3
NLMSG_MIN_TYPE = 16
NLM_F_REQUEST = 1
DELETE_RULE = 0
ADD_RULE = 1
UPDATE_RULE = 2
GET_DYNAMIC_RULES = 3
PAUSE = 4
START = 5
GET_SAVED_RULES = 6


class NetfilterStandTest(unittest.TestCase):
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

    def test_configured_hook_and_priority_control_actual_capture(self):
        # The suite owns the module in a disposable VM. Restore its original
        # configuration before the receiver integration test uses it.
        default = pathlib.Path.cwd() if pathlib.Path("ads_drvctl").exists() else pathlib.Path(__file__).resolve().parents[1] / "drvctl"
        original_dir = pathlib.Path(os.environ.get("KOHMAR_DRVCTL_DIR", default)).resolve()
        controller = original_dir / "ads_drvctl"
        settings = dict(line.split("=", 1) for line in (original_dir / "module.conf").read_text().splitlines()
                        if "=" in line and not line.lstrip().startswith("#"))
        module_dir = (original_dir / next((v.strip() for k, v in settings.items()
                                           if k.strip() == "path_to_ads_drv"), ".")).resolve()
        with tempfile.TemporaryDirectory() as work:
            config = pathlib.Path(work, "module.conf")
            config.write_text(f"path_to_ads_drv={module_dir}\niface=lo\n"
                              "sniffer=on\nlogging=off\ndrop_packets=off\n"
                              "sniffer_memory_map_size=8192\ntargert=local_out\npriority=filter\n")
            subprocess.run([controller, "stop"], cwd=original_dir, check=True)
            try:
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
            finally:
                if pathlib.Path("/sys/module/ads_netfilter").exists():
                    subprocess.run([controller, "stop"], cwd=work, check=True)
                subprocess.run([controller, "start"], cwd=original_dir, check=True)

    def test_setup_device_and_empty_dynamic_rule_list(self):
        self.assertTrue(pathlib.Path("/sys/module/ads_netfilter").is_dir())
        self.assertIn("232 ads_sniffer", pathlib.Path("/proc/devices").read_text())
        device = os.stat(SETUP_DEVICE)
        self.assertTrue(stat.S_ISCHR(device.st_mode))
        self.assertEqual((os.major(device.st_rdev), os.minor(device.st_rdev)), (232, 0))
        with open(SETUP_DEVICE, "rb", buffering=0) as setup:
            self.assertEqual(setup.read(1), b"")

        with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_USERSOCK) as link:
            link.bind((0, 0))
            link.settimeout(2)
            try:
                self.assertEqual(self.request(link, GET_DYNAMIC_RULES), struct.pack("@i", 0))
                self.assertEqual(self.request(link, PAUSE), b"\x01")
            finally:
                self.assertEqual(self.request(link, START), b"\x01")

    def request(self, link, action, rule=(0,) * 8):
        self.sequence = getattr(self, "sequence", 0) + 1
        command = struct.pack("=iiIIIiiII", action, *rule)
        length = 16 + len(command)
        header = struct.pack("=IHHII", length, NLMSG_MIN_TYPE, NLM_F_REQUEST,
                             self.sequence, link.getsockname()[0])
        self.assertEqual(link.sendto(header + command, (0, 0)), length)
        return self.receive_reply(link)

    def receive_reply(self, link):
        response, address = link.recvfrom(256)
        self.assertEqual(address, (0, 0))
        length, message_type, _, sequence, _ = struct.unpack_from("=IHHII", response)
        self.assertEqual(message_type, NLMSG_DONE)
        self.assertEqual(sequence, self.sequence)
        self.assertGreaterEqual(length, 16)
        self.assertLessEqual(length, len(response))
        return response[16:length]

    def test_rule_edit_preserves_identity_and_changes_the_packet_verdict(self):
        rule_id = -17
        localhost = int.from_bytes(socket.inet_aton("127.0.0.1"), "big")
        loopback = ("127.0.0.1", 0)
        with (socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_USERSOCK) as link,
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
                self.assertEqual(self.request(link, GET_DYNAMIC_RULES), struct.pack("=i", 1))
                self.assertEqual(struct.unpack("=iIIiIiII", self.receive_reply(link)),
                                 (rule_id, 1, localhost, -1, localhost, endpoint[1], 2, 1))
                sender.sendto(b"after edit", endpoint)
                self.assertEqual(receiver.recv(64), b"after edit")

                self.assertEqual(self.request(link, DELETE_RULE, (rule_id,) + (0,) * 7), b"\x01")
                self.assertEqual(self.request(link, GET_DYNAMIC_RULES), struct.pack("=i", 0))
            finally:
                setup.write(b"pass_packets\n")
                self.request(link, DELETE_RULE, (rule_id,) + (0,) * 7)

    def test_saved_rule_precedence_survives_reverse_registration(self):
        with (socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_USERSOCK) as link,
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
                    self.assertEqual(self.request(link, GET_SAVED_RULES), struct.pack("=i", 2))
                    self.assertEqual([struct.unpack_from("=i", self.receive_reply(link))[0]
                                      for _ in range(2)], [101, 102])
                    sender.sendto(b"allowed by first saved rule", endpoint)
                    self.assertEqual(receiver.recv(64), b"allowed by first saved rule")
                    for rule in order:
                        self.assertEqual(self.request(link, DELETE_RULE, rule), b"\x01")
            finally:
                setup.write(b"pass_packets\n")
                for rule in (allow, deny):
                    self.request(link, DELETE_RULE, rule)

    def test_rules_can_change_while_loopback_packets_are_captured(self):
        rule_id = -18
        localhost = int.from_bytes(socket.inet_aton("127.0.0.1"), "big")
        stop = threading.Event()
        started = threading.Event()
        errors = []
        with (socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_USERSOCK) as link,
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
                self.assertEqual(self.request(link, GET_DYNAMIC_RULES), struct.pack("=i", 0))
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
        with (open(RING_DEVICE, "r+b", buffering=0) as device,
              mmap.mmap(device.fileno(), RING_SIZE, access=mmap.ACCESS_WRITE) as ring):
            for slot in range(6):
                marker = f"kohmar-ring-wrap-fixture-{slot}".encode()
                self.deliver_udp(marker)
                cursor, = struct.unpack_from("@i", ring)
                self.assertIn(cursor, range(1, RING_SIZE // FRAME_SIZE))
                self.assertTrue(self.contains_packet(ring, marker))
                cursors.append(cursor)

        self.assertTrue(any(after < before for before, after in zip(cursors, cursors[1:])),
                        f"packet cursor never wrapped: {cursors}")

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
