"""Cross-language checks for the optional, network-free codec executables."""

import argparse
import json
import os
from pathlib import Path
import select
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = ROOT / "contracts/benchmark/v1"
sys.path.insert(0, str(CONTRACT))
sys.path.insert(0, str(ROOT / "tools"))
import reference  # noqa: E402
from check_codecs import verify  # noqa: E402
from interaction.codecs import CodecAttempt  # noqa: E402
from interaction.executor import identifier  # noqa: E402


class Codecs(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        shutil.copy(CONTRACT / "schema.json", self.root)
        self.tools = {
            "cpp": [str(args.cpp.resolve())],
            "java": ["java", "-Xmx96m", "-XX:ActiveProcessorCount=2", "-cp", str(args.jar.resolve()),
                     "org.kohmar.web.experiment.infrastructure.benchmark.CodecTool"],
        }

    def invoke(self, role, action, data, valid=True, reason=None):
        (self.root / "input.bin").write_bytes(data)
        target = self.root / "output.bin"
        target.unlink(missing_ok=True)
        if role == "cpp":
            self.assertTrue(args.cpp.is_file(), "C++ codec executable unavailable")
        result = subprocess.run([*self.tools[role], args.codec, action], cwd=self.root, timeout=30, capture_output=True)
        if valid:
            self.assertEqual(result.returncode, 0, (role, action, result.stderr[:250]))
            if action == "measure":
                self.assertEqual(result.stdout, b"ready\nmeasuring\n")
            return target.read_bytes()
        self.assertEqual(result.returncode, 2, (role, action, result.stderr[:250]))
        if reason is not None:
            self.assertEqual(result.stderr, reason)
            self.assertEqual(result.stdout, b"ready\n")
        self.assertFalse(target.exists())

    def cross(self, source):
        data = reference.encode(source)
        for writer, reader in [("cpp", "java"), ("java", "cpp")]:
            payload = self.invoke(writer, "encode", data)
            if args.codec == "K01":
                self.assertEqual(payload, data)
            restored = self.invoke(reader, "decode", payload)
            self.assertEqual(json.loads(restored), source)
            self.assertEqual(reference.encode(json.loads(restored)), data)

    def test_probe_verifies_native_codec_without_input_files(self):
        for codec, expected in ((args.codec, 0), ("K99", 2)):
            result = subprocess.run([*self.tools["cpp"], codec, "probe"], cwd=self.root, timeout=10,
                                    capture_output=True)
            self.assertEqual(result.returncode, expected)
        self.assertFalse((self.root / "output.bin").exists())

    def test_roundtrip(self):
        self.cross(reference.message(42, 0, 0, "alert", 256))

    def test_all_corpora_and_binary_boundaries(self):
        for kind in ["empty", "snapshot", "command", "command_result", "policy", "som"]:
            with self.subTest(kind=kind):
                self.cross(reference.message(2**64 - 1, 1, 1, kind, 0 if kind == "empty" else 256))
        for size in (64, 256, 1024, 4096, 65536):
            with self.subTest(size=size):
                self.cross(reference.message(42, 1, 0, "bytes", size))

    def test_payload_and_frame_limits_are_checked_before_measurement(self):
        minimum = reference.message(42, 0, 0, "command", 128)
        self.cross(minimum)
        small = reference.encode(reference.message(42, 0, 0, "command", 127))
        oversized = b"x" * (262144 + 1)
        for role in self.tools:
            with self.subTest(role=role):
                self.invoke(role, "encode", small, False, b"payload_size\n")
                if args.codec == "K01":
                    self.invoke(role, "measure", small, False, b"payload_size\n")
                self.invoke(role, "measure", oversized, False, b"frame_size\n")

    def test_som_signed_weights_match_java_wire_bytes_and_decode_in_order(self):
        item = reference.message(42, 0, 0, "som", 256)
        item.pop("content_sha256")
        body = item["body"]
        body.update(weights_milli=[-1000000, -8193, -65, -1, 0, 63, 64, 1000000], pad="")
        body["pad"] = "x" * (256 - len(reference.encode(body)))
        source = reference.encode(item | {"content_sha256": reference.digest(item)})
        payload = self.invoke("java", "encode", source)
        with self.subTest(action="decode"):
            self.assertEqual(self.invoke("cpp", "decode", payload), source)
        with self.subTest(action="encode"):
            self.assertEqual(self.invoke("cpp", "encode", source), payload)

    def test_exact_unsigned_presence_and_unicode(self):
        for rule in (None, 0, -(1 << 31), (1 << 31) - 1):
            item = reference.message(1, 0, 0, "alert", 256)
            item.pop("content_sha256")
            body = item["body"]
            body.update(label="Проба 🛰 東京", alert_id=str(2**64 - 1), pad="")
            if rule is None:
                del body["rule_id"]
            else:
                body["rule_id"] = rule
            body["pad"] = "x" * (256 - len(reference.encode(body)))
            self.cross(item | {"content_sha256": reference.digest(item)})

    def test_broken_inputs_fail_closed_and_fresh_process_recovers(self):
        source = reference.message(42, 1, 1, "alert", 256)
        data = reference.encode(source)
        for role in self.tools:
            payload = self.invoke(role, "encode", data)
            for raw in [b"", data[:-1], data.replace(b'"schema_version":1', b'"schema_version":2'),
                        data.replace(b'"sequence":"2"', b'"sequence":"18446744073709551616"'),
                        data.replace(b'"actual_bytes":256', b'"actual_bytes":255'),
                        data.replace(b'"payload_bytes":256', b'"payload_bytes":65537'),
                        data.replace(b'"body":', b'"body":{},"body":'), b"x" * 262145]:
                self.invoke(role, "encode", raw, False)
            for raw in [b"", b"\xff", payload[:-1], payload + b"\x00", b"x" * 262145]:
                self.invoke(role, "decode", raw, False)
            if args.codec == "K02":
                self.assertEqual(payload[:3], b"\x08\x01\x12")
                for raw in [
                    b"\x08\x02" + payload[2:],  # unknown schema
                    payload[2:],  # missing required field
                    payload[:3] + b"\xff" * 10 + payload[4:],  # impossible field length
                    b"\x08\x81\x80\x80\x80\x10" + payload[2:],  # uint32 overflow
                    payload + b"\x08\x01",  # duplicate singular field
                    payload + b"\xf8\x01\x00",  # unrecognized field
                    payload.replace(b"\x10\x01", b"\x10\x7f", 1),  # unknown detector
                ]:
                    self.assertNotEqual(raw, payload)
                    self.invoke(role, "decode", raw, False)
            self.assertEqual(json.loads(self.invoke(role, "decode", payload)), source)

    def test_early_exit_does_not_publish_or_prevent_recovery(self):
        source = reference.encode(reference.message(42, 0, 0, "policy", 256))
        (self.root / "source.json").write_bytes(source)
        for writer, reader in [("cpp", "java"), ("java", "cpp")]:
            payload = self.invoke(writer, "encode", source)
            (self.root / "input.bin").write_bytes(payload)
            target = self.root / "output.bin"
            target.unlink()
            with subprocess.Popen([*self.tools[reader], args.codec, "measure"], cwd=self.root,
                                  stdout=subprocess.PIPE) as process:
                try:
                    self.assertTrue(select.select([process.stdout], [], [], 10)[0])
                    self.assertEqual(process.stdout.readline(), b"ready\n")
                finally:
                    process.kill()
                    process.wait(10)
                self.assertNotEqual(process.returncode, 0)
            self.assertFalse(target.exists())
            self.assertEqual(self.invoke(reader, "decode", payload), source)

    def test_independent_replay_detects_damaged_block_and_wrong_median(self):
        message = reference.message(42, 0, 0, "bytes", 65536)
        request = json.loads((CONTRACT / "codec/request.json").read_bytes())
        request["workload"].update(corpus="bytes", payload_bytes=[65536])
        request["repetitions"] = 1
        request["variants"][0].update(adapter=args.codec, codec={"K01": "json", "K02": "protobuf"}[args.codec])
        plan = dict(schema_version=1, parameters=request, settings=json.loads((CONTRACT / "codec/profile.json").read_bytes()))
        run = dict(attempt_id=identifier(), run_id=identifier(), repeat_index=0, source=message,
                   inputs_sha256=reference.digest(message), variant_id=reference.digest(plan))
        manifest = dict(schema_version=1, request=request, study_id=identifier(), relation="root", plan=plan,
                        plan_sha256=reference.digest(plan), runs=[run])
        trial = CodecAttempt(self.root, args.cpp.resolve(), args.jar.resolve(), manifest, 0, 1)
        result = trial.execute()
        self.assertEqual(result["status"], "complete", result)
        self.assertTrue(result["clean"])
        for pid in result["processes"].values():
            with self.assertRaises(ProcessLookupError):
                os.killpg(pid, 0)
        self.assertEqual(verify(trial.path)["payload_bytes"], 65536)
        report = json.loads((trial.path / "report.json").read_bytes())
        self.assertEqual(report["corpus"], "bytes")
        self.assertEqual(report["payload_bytes"], 65536)
        if "KOHMAR_CODEC_EVIDENCE" in os.environ:
            shutil.copytree(trial.path, Path(os.environ["KOHMAR_CODEC_EVIDENCE"]) / args.codec)
        summary = trial.path / "summary.json"
        original = summary.read_bytes()
        summary.write_bytes(reference.encode(json.loads(original) | {"plan_sha256": "a" * 64}))
        with self.assertRaisesRegex(ValueError, "plan"):
            verify(trial.path)
        summary.write_bytes(original)
        block = trial.path / "cpp/block-0.jsonl"
        raw = block.read_bytes()
        block.write_bytes(raw[:-1])
        with self.assertRaisesRegex(ValueError, "raw block"):
            verify(trial.path)
        block.write_bytes(raw)
        for file in ("report.json", "summary.json"):
            path = trial.path / file
            data = json.loads(path.read_bytes())
            data.get("report", data)["operations"][0]["ns_per_object"] += 1
            path.write_bytes(reference.encode(data))
        with self.assertRaisesRegex(ValueError, "ns_per_object"):
            verify(trial.path)

    def test_measurement_distinguishes_cold_warm_and_loop_cost(self):
        source = reference.encode(reference.message(42, 0, 0, "bytes", 1024))
        (self.root / "source.json").write_bytes(source)
        for writer, reader in [("cpp", "java"), ("java", "cpp")]:
            payload = self.invoke(writer, "encode", source)
            rows = self.invoke(reader, "measure", payload)
            records = [json.loads(row) for row in rows.splitlines()]
            for operation in ("loop", "encode", "encode_reuse", "decode"):
                batch = [r for r in records if r["operation"] == operation]
                self.assertEqual([r["phase"] for r in batch], ["cold"] + ["warm"] * 9)
                self.assertEqual(batch[0]["objects"], 1)
                self.assertTrue(all(int(r["elapsed_ns"]) >= 0 and r["objects"] > 0 for r in batch))
                self.assertTrue(all(r["codec"] == args.codec and r["language"] == reader for r in batch))
                self.assertTrue(all(r["encoded_bytes"] == len(payload) for r in batch))
                self.assertTrue(all(r["check"] for r in batch))
            self.invoke(reader, "measure", payload[:-1], False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--cpp", type=Path, required=True)
    parser.add_argument("--jar", type=Path, required=True)
    parser.add_argument("--codec", required=True)
    args, remaining = parser.parse_known_args()
    unittest.main(argv=[sys.argv[0], *remaining], verbosity=2)
