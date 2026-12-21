"""Check the C ABI and isolated Java agent against independent byte sums."""

import argparse
import ctypes as c
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from check_native import verify_attempt  # noqa: E402
from interaction.executor import store  # noqa: E402
from interaction.native import NativeAttempt  # noqa: E402
from interaction.t01 import CONTRACT, read, study_tool  # noqa: E402

PROTOCOLS = {"T08": "jni", "T09": "ffm", "T11": "jna"}


class NativeCalls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)

    def attempt(self, *, count=100, fixture=None, generation=1, check_jni=False, proof=None, seed="42"):
        with tempfile.TemporaryDirectory() as path:
            source = Path(path)
            request = read(CONTRACT, "request.json")
            request.update(variants=[dict(adapter=args.adapter, codec="bytes", profile="local")], placement="in_process", repetitions=1)
            request["workload"].update(direction="java_native", corpus="bytes", rate_per_second=[count], seed=seed)
            request["timing"].update(warmup_s=1, measure_s=1, drain_s=2, cooldown_s=0)
            settings = read(CONTRACT, "profile.json")
            settings["transport"].update(protocol=PROTOCOLS[args.adapter], method="call", client="java", security="agent_process", ack="local",
                                         poll_ms=0, batch_limit=4, initial_poll="none", missed_tick="none", native_abi=1)
            del settings["transport"]["certificate_profile"]
            shutil.copy(CONTRACT / "schema.json", source)
            store(source, "profile.json", settings)
            store(source, "request.json", request)
            study_tool(shutil.which("java"), args.jar, source, "prepare")
            manifest = read(source, "manifest.json")
        return NativeAttempt(self.directory, args.cpp, args.jar, manifest, 0, generation, fixture=fixture, check_jni=check_jni, proof=proof)

    def check_clean(self, attempt, result):
        self.assertTrue(result["clean"], result)
        self.assertFalse(attempt.work.exists())
        self.assertFalse(attempt.quarantined())
        if args.evidence:
            shutil.copytree(attempt.path, args.evidence / attempt.attempt_id)

    def test_probe_with_denied_native_access(self):
        if args.adapter == "T08":
            return
        outcome = subprocess.run([shutil.which("java"), "--illegal-native-access=deny", "-jar", str(args.jar),
                                  "probe", args.adapter, str(args.cpp.with_name("libbenchmark_native.so"))],
                                 capture_output=True, check=False, timeout=20)
        self.assertNotEqual(outcome.returncode, 0)
        self.assertIn(b"IllegalCallerException", outcome.stderr)

    def test_c_abi_uses_little_endian_and_returns_typed_failures(self):
        library = c.CDLL(str(args.cpp.with_name("libbenchmark_native.so")))
        library.kohmar_call_sum.argtypes = (c.c_uint32, c.c_void_p, c.c_uint32, c.c_uint32, c.c_void_p, c.c_uint32)
        self.assertEqual(library.kohmar_call_abi(), 1)
        self.assertEqual(library.kohmar_call_empty(2), 1)
        out = c.create_string_buffer(b"x" * 16, 16)
        sample = b"\xff\xff\x02"
        self.assertEqual(library.kohmar_call_sum(1, sample, 3, 1, out, 7), 3)
        self.assertEqual(out.raw, b"x" * 16)
        self.assertEqual(library.kohmar_call_sum(2, sample, 3, 1, out, 16), 1)
        self.assertEqual(library.kohmar_call_sum(1, sample, 65537, 1, out, 16), 2)
        self.assertEqual(library.kohmar_call_sum(1, sample, 3, 1, out, 8), 0)
        self.assertEqual(out.raw[:8], b"\0\x02" + b"\0" * 6)
        self.assertEqual(library.kohmar_call_sum(1, None, 0, 1, out, 8), 0)
        self.assertEqual(out.raw[:8], b"\0" * 8)

    def test_changed_build_is_rejected_before_starting_agent(self):
        from interaction.passport import digest

        proof = dict(java_sha256=digest(args.jar), native_sha256="0" * 64)
        attempt = self.attempt(count=4, proof=proof)
        result = attempt.execute()
        self.check_clean(attempt, result)
        self.assertEqual(result["reason"], "build_changed")
        self.assertEqual(result["processes"], {})
        self.assertFalse(result["complete"])

    def test_jna_dependency_hash_is_checked_before_starting_agent(self):
        if args.adapter != "T11":
            return
        from interaction.passport import digest

        proof = dict(java_sha256=digest(args.jar), native_sha256=digest(args.cpp.with_name("libbenchmark_native.so")),
                     jna_sha256="0" * 64)
        attempt = self.attempt(count=4, proof=proof)
        result = attempt.execute()
        self.check_clean(attempt, result)
        self.assertEqual(result["reason"], "build_changed")
        self.assertEqual(result["processes"], {})

    def test_jna_preserves_the_unsigned_seed_boundary(self):
        if args.adapter != "T11":
            return
        attempt = self.attempt(count=4, seed="18446744073709551615")
        result = attempt.execute()
        self.check_clean(attempt, result)
        self.assertEqual(result["status"], "complete", result)
        self.assertEqual(verify_attempt(attempt.path)["acknowledged"], "4")

    def test_cancel_preserves_incomplete_index_after_stopping_agent(self):
        attempt = self.attempt()
        result = attempt.execute(lambda: attempt.phase == "measuring")
        self.check_clean(attempt, result)
        self.assertEqual(result["status"], "cancelled", result)
        self.assertFalse(result["complete"])
        index = read(attempt.path / "java", "index.json")
        self.assertFalse(index["complete"])
        self.assertLess(index["completed"], 100)
        self.assertFalse((attempt.path / "report.json").exists())

    def test_all_modes_repeat_in_a_new_jvm(self):
        for generation in (1, 2):
            attempt = self.attempt(generation=generation, check_jni=args.adapter != "T11")
            result = attempt.execute()
            self.check_clean(attempt, result)
            self.assertEqual(result["status"], "complete", result)
            report = verify_attempt(attempt.path)
            self.assertEqual(report["acknowledged"], "100")
            self.assertEqual(report["operations"]["array"]["copy_bytes"], 25600)
            self.assertEqual(report["operations"]["batch"]["transitions"], 25)

    def test_wrong_version_and_crash_release_the_agent_then_next_attempt_passes(self):
        for fixture in ("wrong_abi", "crash_fixture"):
            attempt = self.attempt(fixture=fixture)
            result = attempt.execute()
            self.check_clean(attempt, result)
            self.assertEqual(result["status"], "failed", result)
            self.assertFalse((attempt.path / "report.json").exists())
            if fixture == "crash_fixture":
                self.assertEqual(result["agent_exit"], {"java": -signal.SIGABRT})
        attempt = self.attempt(count=4, generation=2)
        result = attempt.execute()
        self.check_clean(attempt, result)
        self.assertEqual(result["status"], "complete", result)
        self.assertEqual(verify_attempt(attempt.path)["acknowledged"], "4")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--adapter", choices=PROTOCOLS, default="T08")
    parser.add_argument("--cpp", type=lambda value: Path(value).resolve(), required=True)
    parser.add_argument("--jar", type=lambda value: Path(value).resolve(), required=True)
    parser.add_argument("--evidence", type=Path, default=os.environ.get("KOHMAR_NATIVE_EVIDENCE"))
    args, tests = parser.parse_known_args()
    unittest.main(argv=[sys.argv[0], *tests], verbosity=2)
