"""Exercise the mmap ABI from separate processes with synthetic frames."""

import argparse
from concurrent.futures import ThreadPoolExecutor, TimeoutError
import ctypes as c
import mmap
import multiprocessing
import struct
import os
import signal
from pathlib import Path
import tempfile
import unittest

LIMIT = 1024 * 1024


class Ring:
    def __init__(self, library):
        self.lib = c.CDLL(str(library))
        self.lib.kohmar_ring_abi.restype = c.c_uint32
        self.lib.kohmar_ring_create.argtypes = [c.c_char_p, c.c_uint32]
        self.lib.kohmar_ring_destroy.argtypes = [c.c_char_p, c.c_uint32]
        self.lib.kohmar_ring_open.argtypes = [c.c_char_p, c.c_uint32, c.c_uint32, c.POINTER(c.c_void_p)]
        self.lib.kohmar_ring_send.argtypes = [c.c_void_p, c.c_void_p, c.c_uint32, c.c_uint32, c.POINTER(c.c_uint64)]
        self.lib.kohmar_ring_receive.argtypes = [c.c_void_p, c.c_void_p, c.c_uint32, c.c_uint32,
                                               c.POINTER(c.c_uint32), c.POINTER(c.c_uint64)]
        self.lib.kohmar_ring_peak.argtypes = [c.c_void_p]
        self.lib.kohmar_ring_peak.restype = c.c_uint32
        self.lib.kohmar_ring_close.argtypes = [c.c_void_p]
        self.lib.kohmar_ring_close.restype = None
        self.handle = c.c_void_p()
        self.buffer = c.create_string_buffer(LIMIT)

    def attach(self, path, generation, role):
        return self.lib.kohmar_ring_open(path, generation, role, c.byref(self.handle))

    def send(self, data, timeout=2000):
        publication = c.c_uint64()
        status = self.lib.kohmar_ring_send(self.handle, data, len(data), timeout, c.byref(publication))
        return status, publication.value

    def receive(self, timeout=2000):
        size, publication = c.c_uint32(), c.c_uint64()
        status = self.lib.kohmar_ring_receive(self.handle, self.buffer, LIMIT, timeout, c.byref(size), c.byref(publication))
        return status, publication.value, self.buffer.raw[:size.value]

    def close(self):
        self.lib.kohmar_ring_close(self.handle)


def payload(index):
    return bytes([index]) * (1 + (index * 97) % 2048)


def respond(library, path, generation):
    ring = Ring(library)
    if ring.attach(path, generation, 1) != 0:
        raise RuntimeError("attach")
    try:
        for expected in range(100):
            status, publication, message = ring.receive()
            if status != 0 or publication != expected + 1 or message != payload(expected):
                raise RuntimeError("request")
            if ring.send(message[::-1] + b"\0") != (0, publication):
                raise RuntimeError("reply")
    finally:
        ring.close()


def prepare_slot_without_publishing(path, ready):
    # The fixture models termination after copying bytes and before posting readySlots.
    with open(path, "r+b", buffering=0) as file, mmap.mmap(file.fileno(), 0) as mapping:
        mapping[320:340] = struct.pack("<QII4s", 1, 16, 1, b"part")
        ready.set()
        signal.pause()


def attach_without_reading(library, path, ready):
    ring = Ring(library)
    if ring.attach(path, 1, 1) != 0:
        raise RuntimeError("attach")
    ready.set()
    signal.pause()


class RingAbi(unittest.TestCase):
    def test_unpublished_slot_stays_invisible_after_producer_exit(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.fsencode(Path(folder) / "ring")
            ring = Ring(args.library)
            self.assertEqual(ring.lib.kohmar_ring_create(path, 1), 0)
            self.assertEqual(ring.attach(path, 1, 1), 0)
            context = multiprocessing.get_context("spawn")
            ready = context.Event()
            child = context.Process(target=prepare_slot_without_publishing, args=(path, ready))
            child.start()
            try:
                self.assertTrue(ready.wait(4))
                child.kill()
                child.join(4)
                self.assertIsNotNone(child.exitcode)
                self.assertEqual(ring.receive(20), (1, 0, b""))
            finally:
                if child.is_alive():
                    child.kill()
                    child.join()
                child.close()
                ring.close()
                self.assertEqual(ring.lib.kohmar_ring_destroy(path, 1), 0)

    def test_consumer_exit_does_not_release_full_queue(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.fsencode(Path(folder) / "ring")
            ring = Ring(args.library)
            self.assertEqual(ring.lib.kohmar_ring_create(path, 1), 0)
            self.assertEqual(ring.attach(path, 1, 0), 0)
            context = multiprocessing.get_context("spawn")
            ready = context.Event()
            consumer = context.Process(target=attach_without_reading, args=(args.library, path, ready))
            consumer.start()
            try:
                self.assertTrue(ready.wait(4))
                for index in range(8):
                    self.assertEqual(ring.send(payload(index)), (0, index + 1))
                with ThreadPoolExecutor(max_workers=1) as pool:
                    pending = pool.submit(ring.send, payload(8), 1000)
                    with self.assertRaises(TimeoutError):
                        pending.result(timeout=0.1)
                    consumer.kill()
                    consumer.join(4)
                    self.assertEqual(consumer.exitcode, -signal.SIGKILL)
                    self.assertEqual(pending.result(), (1, 0))
                self.assertEqual(ring.lib.kohmar_ring_peak(ring.handle), 8)
            finally:
                if consumer.is_alive():
                    consumer.kill()
                    consumer.join()
                consumer.close()
                ring.close()
                self.assertEqual(ring.lib.kohmar_ring_destroy(path, 1), 0)
            self.assertFalse(Path(os.fsdecode(path)).exists())

    def test_wrap_full_and_recreate(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.fsencode(Path(folder) / "ring")
            ring = Ring(args.library)
            self.assertEqual(ring.lib.kohmar_ring_abi(), 1)
            for generation in (1, 2):
                self.assertEqual(ring.lib.kohmar_ring_create(path, generation), 0)
                self.assertEqual(ring.lib.kohmar_ring_create(path, generation), 3)
                self.assertEqual(ring.attach(path, generation + 1, 0), 4)
                self.assertEqual(ring.attach(path, generation, 0), 0)
                try:
                    self.assertEqual(ring.receive(10), (1, 0, b""))
                    for index in range(8):
                        self.assertEqual(ring.send(payload(index)), (0, index + 1))
                    self.assertEqual(ring.send(payload(8), 10), (1, 0))
                    self.assertEqual(ring.lib.kohmar_ring_peak(ring.handle), 8)
                    child = multiprocessing.get_context("spawn").Process(
                        target=respond, args=(args.library, path, generation))
                    child.start()
                    try:
                        for index in range(100):
                            self.assertEqual(ring.receive(), (0, index + 1, payload(index) + b"\0"))
                            if index + 8 < 100:
                                self.assertEqual(ring.send(payload(index + 8)), (0, index + 9))
                        child.join(4)
                        self.assertEqual(child.exitcode, 0)
                    finally:
                        if child.is_alive():
                            child.kill()
                            child.join()
                        child.close()
                finally:
                    ring.close()
                    self.assertEqual(ring.lib.kohmar_ring_destroy(path, generation), 0)
                self.assertFalse(Path(os.fsdecode(path)).exists())


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--library", required=True, type=Path)
    args, rest = parser.parse_known_args()
    unittest.main(argv=[__file__, *rest], verbosity=2)
