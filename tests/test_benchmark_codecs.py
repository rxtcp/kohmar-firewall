"""Cross-language checks for the optional, network-free codec executables."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CONTRACT = ROOT / "contracts/benchmark/v1"
sys.path.insert(0, str(CONTRACT))
sys.path.insert(0, str(ROOT / "tools"))
import reference  # noqa: E402
from check_codecs import binary_frame, verify  # noqa: E402
from interaction.codecs import CodecAttempt, summarize  # noqa: E402
from interaction.executor import identifier  # noqa: E402
from interaction.peer import Failure  # noqa: E402


class Codecs(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        shutil.copy(CONTRACT / "schema.json", self.root)
        self.tools = {
            "cpp": [str(args.cpp.resolve())],
            "java": ["java", "-Xmx96m", "-XX:ActiveProcessorCount=2", "-XX:-UsePerfData", "-cp", str(args.jar.resolve()),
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
            self.assertEqual(result.stderr.splitlines()[-1:], reason.splitlines())
        if action == "measure":
            self.assertEqual(result.stdout, b"ready\n")
        self.assertFalse(target.exists())
        if "KOHMAR_CODEC_EVIDENCE" in os.environ:
            log = Path(os.environ["KOHMAR_CODEC_EVIDENCE"]) / f"{args.codec}-rejections.jsonl"
            log.parent.mkdir(parents=True, exist_ok=True)
            with log.open("ab") as stream:
                stream.write(reference.encode(dict(test=self.id(), agent=role, action=action, size=len(data),
                                                   input_sha256=hashlib.sha256(data).hexdigest(),
                                                   exit=result.returncode, output=target.exists(),
                                                   reason=result.stderr.splitlines()[-1].decode("ascii"),
                                                   signals=result.stdout.decode("ascii").splitlines())) + b"\n")

    def cross(self, source, name):
        data = reference.encode(source)
        frames = {}
        restored = {}
        for writer, reader in [("cpp", "java"), ("java", "cpp")]:
            frames[writer] = self.invoke(writer, "encode", data)
            if args.codec == "K01":
                self.assertEqual(frames[writer], data)
            restored[reader] = self.invoke(reader, "decode", frames[writer])
            self.assertEqual(restored[reader], data)
        self.assertEqual(frames["cpp"], frames["java"])
        if args.codec == "K07":
            self.assertEqual(frames["cpp"], binary_frame(source))
            if name == "empty-0":
                self.assertEqual(frames["cpp"], bytes.fromhex((CONTRACT / "codec/binary-v1-empty.hex").read_text()))
        if "KOHMAR_CODEC_EVIDENCE" in os.environ:
            directory = Path(os.environ["KOHMAR_CODEC_EVIDENCE"]) / "cross" / args.codec / name
            directory.mkdir(parents=True)
            (directory / "source.json").write_bytes(data)
            for role in self.tools:
                (directory / f"{role}.bin").write_bytes(frames[role])
                (directory / f"{role}-restored.json").write_bytes(restored[role])
            comparison = dict(codec=args.codec, corpus=source["corpus"], payload_bytes=source["payload_bytes"],
                              inputs_sha256=reference.digest(source), content_sha256=source["content_sha256"],
                              frame_sha256=hashlib.sha256(frames["cpp"]).hexdigest(),
                              directions=["cpp_to_java", "java_to_cpp"])
            (directory / "comparison.json").write_bytes(reference.encode(comparison) + b"\n")

    @staticmethod
    def with_padded_body(message, body):
        body = body | {"pad": ""}
        pad = message["payload_bytes"] - len(reference.encode(body))
        assert pad >= 0
        body["pad"] = "x" * pad
        source = message | {"body": body}
        del source["content_sha256"]
        return source | {"content_sha256": reference.digest(source)}

    def test_probe_verifies_java_codec_without_input_files(self):
        for codec, expected in ((args.codec, 0), ("K99", 2)):
            result = subprocess.run([*self.tools["java"], codec, "probe"], cwd=self.root, timeout=10,
                                    capture_output=True)
            self.assertEqual(result.returncode, expected, result.stderr)
        self.assertFalse((self.root / "output.bin").exists())

    def test_probe_verifies_native_codec_without_input_files(self):
        for codec, expected in ((args.codec, 0), ("K99", 2)):
            result = subprocess.run([*self.tools["cpp"], codec, "probe"], cwd=self.root, timeout=10,
                                    capture_output=True)
            self.assertEqual(result.returncode, expected)
        self.assertFalse((self.root / "output.bin").exists())

    def test_roundtrip(self):
        self.cross(reference.message(42, 0, 0, "alert", 256), "alert-256")

    def test_all_corpora_and_binary_boundaries(self):
        for kind in ["empty", "snapshot", "command", "command_result", "policy", "som"]:
            with self.subTest(kind=kind):
                size = 0 if kind == "empty" else 256
                self.cross(reference.message(42, 0, 0, kind, size), f"{kind}-{size}")
        for size in (0, 64, 256, 1024, 4096, 65536):
            with self.subTest(size=size):
                self.cross(reference.message(42, 0, 0, "bytes", size), f"bytes-{size}")

    def test_payload_and_frame_limits_are_checked_before_measurement(self):
        minimum = reference.message(42, 0, 0, "command", 128)
        self.cross(minimum, "command-128")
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
        body = item["body"] | {"weights_milli": [-1000000, -8193, -65, -1, 0, 63, 64, 1000000]}
        self.cross(self.with_padded_body(item, body), "som-signed-weights")

    def test_exact_unsigned_presence_and_unicode(self):
        for rule in (None, 0, -(1 << 31), (1 << 31) - 1):
            item = reference.message(1, 0, 0, "alert", 256)
            item["sequence"] = str(2**53 + 1)
            body = item["body"] | dict(label="Проба 🛰 東京", alert_id=str(2**64 - 1), detector="som")
            if args.codec == "K07":
                body["label"] = "\ufeff" + body["label"]
            if rule is None:
                del body["rule_id"]
            else:
                body["rule_id"] = rule
            source = self.with_padded_body(item, body)
            self.cross(source, f"alert-rule-{rule}")
            if args.codec == "K07" and rule is None:
                (self.root / "source.json").write_bytes(reference.encode(source))
                for role in self.tools:
                    self.invoke(role, "measure", binary_frame(source))

    def test_snapshot_and_command_result_preserve_presence_and_status(self):
        snapshot = reference.message(2**64 - 1, 1, 1, "snapshot", 256)
        body = snapshot["body"] | {"capture_active": False}
        self.cross(self.with_padded_body(snapshot, body), "snapshot-false-zero-cpu")
        del body["cpu_milli_pct"]
        self.cross(self.with_padded_body(snapshot, body), "snapshot-false-absent-cpu")
        result = reference.message(42, 0, 0, "command_result", 256)
        for status in ("pending", "rejected"):
            self.cross(self.with_padded_body(result, result["body"] | {"status": status}), f"command-result-{status}")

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
            self.assertEqual(json.loads(self.invoke(role, "decode", payload)), source)

    def test_rejected_measurement_reports_reason_without_output_and_recovers(self):
        source = reference.message(42, 0, 0, "alert", 256)
        data = reference.encode(source)
        (self.root / "source.json").write_bytes(data)
        for writer, reader in [("cpp", "java"), ("java", "cpp")]:
            frame = self.invoke(writer, "encode", data)
            checksum = source["content_sha256"].encode("ascii")
            replacement = b"0" * 64
            if args.codec == "K07":
                checksum = bytes.fromhex(source["content_sha256"])
                replacement = bytes(32)
            cases = [
                ("wrong_checksum", frame.replace(checksum, replacement, 1), b"checksum\n"),
                ("truncated", frame[:-1],
                 {"K01": b"syntax\n", "K02": b"protobuf\n", "K03": b"messagepack\n", "K04": b"cbor\n",
                  "K06": b"capnp_segment\n", "K07": b"binary_length\n"}.get(args.codec)),
            ]
            if args.codec == "K01":
                cases += [
                    ("unknown_version", data.replace(b'"schema_version":1', b'"schema_version":2'), b"range\n"),
                    ("missing_field", reference.encode({k: v for k, v in source.items() if k != "source_id"}),
                     b"required\n"),
                    ("overflow", data.replace(b'"sequence":"1"', b'"sequence":"18446744073709551616"'), b"u64\n"),
                    ("wrong_length", data.replace(b'"actual_bytes":256', b'"actual_bytes":255'), b"size\n"),
                    ("duplicate_key", data.replace(b'"body":', b'"body":{},"body":'), b"duplicate\n"),
                ]
            elif args.codec == "K02":
                self.assertEqual(frame[:3], b"\x08\x01\x12")
                cases += [
                    ("unknown_version", b"\x08\x02" + frame[2:], b"range\n"),
                    ("missing_field", frame[2:], b"required\n"),
                    ("wrong_length", frame[:3] + b"\xff" * 10 + frame[4:], b"protobuf\n"),
                    ("overflow", b"\x08\x81\x80\x80\x80\x10" + frame[2:], b"noncanonical_protobuf\n"),
                    ("duplicate_field", frame + b"\x08\x01", b"noncanonical_protobuf\n"),
                    ("unknown_field", frame + b"\xf8\x01\x00", b"noncanonical_protobuf\n"),
                    ("unknown_enum", frame.replace(b"\x10\x01", b"\x10\x7f", 1), b"enum\n"),
                ]
            elif args.codec == "K03":
                version = b"\xaeschema_version\x01"
                self.assertIn(version, frame)
                self.assertEqual(frame[0], 0x8A)
                extended = bytes((0x8B,)) + frame[1:]
                cases += [
                    ("unknown_version", frame.replace(version, version[:-1] + b"\x02", 1), b"range\n"),
                    ("nonminimal_integer", frame.replace(version, version[:-1] + b"\xcc\x01", 1),
                     b"noncanonical_messagepack\n"),
                    ("duplicate_key", extended + version, b"duplicate\n"),
                    ("unknown_key", extended + b"\xa1z\x00", None),
                    ("trailing_frame", frame + b"\x00", b"messagepack\n"),
                    ("extension", frame.replace(version, version[:-1] + b"\xd4\x00\x01", 1),
                     None),
                ]
            elif args.codec == "K04":
                version = b"\x6eschema_version\x01"
                self.assertIn(version, frame)
                self.assertEqual(frame[0], 0xAA)
                cases += [
                    ("unknown_version", frame.replace(version, version[:-1] + b"\x02", 1), b"range\n"),
                    ("nonminimal_integer", frame.replace(version, version[:-1] + b"\x18\x01", 1), None),
                    ("duplicate_key", b"\xab" + frame[1:] + version, None),
                    ("unknown_key", b"\xab\x61z\x00" + frame[1:], None),
                    ("trailing_frame", frame + b"\x00", b"cbor\n"),
                    ("indefinite_map", b"\xbf" + frame[1:] + b"\xff", None),
                    ("disallowed_tag", frame.replace(version, version[:-1] + b"\xc0\x01", 1), None),
                    ("excessive_items", b"\xb8\x11" + b"\x61a\x00" * 17, None),
                    ("excessive_depth", b"\xa1\x61a" + b"\x81" * 7 + b"\x00", None),
                ]
            elif args.codec == "K05":
                root, = struct.unpack_from("<I", frame)
                vtable = root - struct.unpack_from("<i", frame, root)[0]
                version = root + struct.unpack_from("<H", frame, vtable + 4)[0]
                body = root + struct.unpack_from("<H", frame, vtable + 22)[0]
                vector = body + struct.unpack_from("<I", frame, body)[0]
                entry = vector + 4 + struct.unpack_from("<I", frame, vector + 4)[0]
                entry_vtable = entry - struct.unpack_from("<i", frame, entry)[0]
                identifier = entry + struct.unpack_from("<H", frame, entry_vtable + 4)[0]

                def changed(position, value, raw=frame):
                    return raw[:position] + struct.pack("<I", value) + raw[position + 4:]

                cases += [
                    ("unknown_version", changed(version, 2), b"range\n"),
                    ("root_offset", changed(0, 0xfffffff0), b"flatbuffers\n"),
                    ("vtable_offset", changed(root, 0x7ffffff0), b"flatbuffers\n"),
                    ("vector_offset", changed(body, 0x7ffffff0), b"flatbuffers\n"),
                    ("vector_length", changed(vector, 0x7ffffff0), b"flatbuffers\n"),
                    ("child_offset", changed(vector + 4, 0x7ffffff0), b"flatbuffers\n"),
                    ("unknown_field", frame[:identifier] + b"\xff" + frame[identifier + 1:], b"flatbuffers_field\n"),
                    ("file_identifier", frame[:4] + b"K05B" + frame[8:], b"flatbuffers\n"),
                    ("trailing_frame", frame + b"\x00", b"noncanonical_flatbuffers\n"),
                ]
            elif args.codec == "K06":
                relative, = struct.unpack_from("<i", frame, 8)
                self.assertEqual(relative & 3, 0)
                version = 16 + (relative >> 2) * 8
                cases += [
                    ("unknown_version", frame[:version] + struct.pack("<I", 2) + frame[version + 4:], b"range\n"),
                    ("multiple_segments", struct.pack("<I", 1) + frame[4:], b"capnp_segment\n"),
                    ("zero_segment_length", frame[:4] + bytes(4) + frame[8:], b"capnp_segment\n"),
                    ("overlong_segment", frame[:4] + struct.pack("<I", 0xffffffff) + frame[8:], b"capnp_segment\n"),
                    ("root_pointer", frame[:8] + struct.pack("<I", 0x7ffffffc) + frame[12:], b"capnp\n"),
                    ("unknown_field", frame.replace(b"label\x00", b"lxbcl\x00", 1), b"unknown\n"),
                    ("trailing_frame", frame + bytes(8), b"capnp_segment\n"),
                ]
            else:
                count = 60
                for _ in range(3):
                    count += 2 + struct.unpack_from("<H", frame, count)[0]
                field = count + 1
                self.assertGreater(frame[count], 0)
                cases += [
                    ("wire_version", frame[:3] + b"\x02" + frame[4:], b"binary_version\n"),
                    ("unknown_version", frame[:8] + b"\x02" + frame[9:], b"range\n"),
                    ("reserved_flags", frame[:10] + b"\x01" + frame[11:], b"binary_header\n"),
                    ("string_offset", frame[:60] + b"\xff\xff" + frame[62:], b"binary_length\n"),
                    ("utf8", frame[:62] + b"\x80" + frame[63:], b"binary_text\n"),
                    ("field_count", frame[:count] + b"\x11" + frame[count + 1:], b"binary_length\n"),
                    ("unknown_field", frame[:field] + b"\xff" + frame[field + 1:], b"binary_field\n"),
                    ("wrong_type", frame[:field + 1] + b"\xff" + frame[field + 2:], b"binary_type\n"),
                    ("field_length", frame[:field + 2] + b"\xff" * 4 + frame[field + 6:], b"binary_length\n"),
                    ("trailing_frame", frame + b"\x00", b"binary_length\n"),
                ]
            for name, invalid, reason in cases:
                with self.subTest(reader=reader, case=name):
                    self.assertNotEqual(invalid, frame)
                    self.invoke(reader, "measure", invalid, False, reason)
                    self.assertEqual(self.invoke(reader, "decode", frame), data)

    def test_early_exit_does_not_publish_or_prevent_recovery(self):
        source = reference.message(42, 0, 0, "policy", 256)
        for role in self.tools:
            with self.subTest(role=role):
                attempt = self.attempt(source)
                killed = False

                def stop_agent(attempt=attempt, role=role):
                    nonlocal killed
                    peer = attempt.peers.get(f"{role}-measure")
                    if peer is not None and not killed:
                        peer.process.kill()
                        killed = True
                    return False

                failed = attempt.execute(stop_agent)
                self.assertTrue(killed)
                self.assertEqual((failed["status"], failed["reason"]), ("failed", "agent_exit"), failed)
                self.assertFalse((attempt.path / "report.json").exists())
                self.assertFalse((attempt.path / "summary.json").exists())
                self.assert_clean(attempt, failed)

                retry = self.attempt(source)
                completed = retry.execute()
                self.assertEqual(completed["status"], "complete", completed)
                self.assertNotEqual(completed["attempt_id"], failed["attempt_id"])
                self.assertEqual(verify(retry.path)["inputs_sha256"], reference.digest(source))
                self.assert_clean(retry, completed)
                if "KOHMAR_CODEC_EVIDENCE" in os.environ:
                    directory = Path(os.environ["KOHMAR_CODEC_EVIDENCE"]) / "recovery" / args.codec / role
                    shutil.copytree(attempt.path, directory / "failed")
                    shutil.copytree(retry.path, directory / "retry")

    def attempt(self, message):
        request = json.loads((CONTRACT / "codec/request.json").read_bytes())
        request["workload"].update(corpus=message["corpus"], payload_bytes=[message["payload_bytes"]])
        request["repetitions"] = 1
        request["variants"][0].update(
            adapter=args.codec, codec={"K01": "json", "K02": "protobuf", "K03": "messagepack", "K04": "cbor",
                                       "K05": "flatbuffers", "K06": "capnp", "K07": "binary"}[args.codec])
        plan = dict(schema_version=1, parameters=request, settings=json.loads((CONTRACT / "codec/profile.json").read_bytes()))
        run = dict(attempt_id=identifier(), run_id=identifier(), repeat_index=0, source=message,
                   inputs_sha256=reference.digest(message), variant_id=reference.digest(plan))
        manifest = dict(schema_version=1, request=request, study_id=identifier(), relation="root", plan=plan,
                        plan_sha256=reference.digest(plan), runs=[run])
        return CodecAttempt(self.root, args.cpp.resolve(), args.jar.resolve(), manifest, 0, 1)

    def assert_clean(self, attempt, result):
        self.assertTrue(result["clean"])
        self.assertFalse(attempt.quarantined())
        self.assertFalse(attempt.work.exists())
        for pid in result["processes"].values():
            with self.assertRaises(ProcessLookupError):
                os.killpg(pid, 0)

    def test_independent_replay_detects_damaged_block_and_wrong_median(self):
        trial = self.attempt(reference.message(42, 0, 0, "bytes", 65536))
        result = trial.execute()
        self.assertEqual(result["status"], "complete", result)
        self.assert_clean(trial, result)
        self.assertEqual(verify(trial.path)["payload_bytes"], 65536)
        report = json.loads((trial.path / "report.json").read_bytes())
        self.assertEqual(report["corpus"], "bytes")
        self.assertEqual(report["payload_bytes"], 65536)
        if "KOHMAR_CODEC_EVIDENCE" in os.environ:
            shutil.copytree(trial.path, Path(os.environ["KOHMAR_CODEC_EVIDENCE"]) / args.codec)
        schema = {"K02": ["messages.proto"], "K05": ["messages.fbs"], "K06": ["messages.capnp"],
                  "K07": ["binary-v1.json"]}.get(args.codec, [])
        for name in ["events.json", "schema.json"] + schema:
            path = trial.path / name
            with self.subTest(damaged=name):
                original = path.read_bytes()
                try:
                    path.write_bytes(b"[]")
                    with self.assertRaises(ValueError):
                        verify(trial.path)
                finally:
                    path.write_bytes(original)
        summary = trial.path / "summary.json"
        original = summary.read_bytes()
        summary.write_bytes(reference.encode(json.loads(original) | {"plan_sha256": "a" * 64}))
        with self.assertRaisesRegex(ValueError, "plan"):
            verify(trial.path)
        summary.write_bytes(original)
        block = trial.path / "cpp/block-0.jsonl"
        raw = block.read_bytes()
        first, rest = raw.split(b"\n", 1)
        damaged = reference.encode(json.loads(first) | {"check": "0"}) + b"\n" + rest
        block.write_bytes(damaged)
        with self.assertRaisesRegex(ValueError, "raw block"):
            verify(trial.path)
        index = trial.path / "cpp/index.json"
        original_index = index.read_bytes()
        updated = json.loads(original_index)
        updated["blocks"][0].update(bytes=len(damaged), sha256=hashlib.sha256(damaged).hexdigest())
        index.write_bytes(reference.encode(updated))
        with self.assertRaisesRegex(ValueError, "observation checksum"):
            verify(trial.path)
        index.write_bytes(original_index)
        block.write_bytes(raw)
        for file in ("report.json", "summary.json"):
            path = trial.path / file
            data = json.loads(path.read_bytes())
            data.get("report", data)["operations"][0]["ns_per_object"] += 1
            path.write_bytes(reference.encode(data))
        with self.assertRaisesRegex(ValueError, "ns_per_object"):
            verify(trial.path)

    def test_coordinator_rejects_bad_checksum_incorrect_batch_and_missing_block(self):
        item = reference.message(42, 0, 0, "bytes", 64)
        source = reference.encode(item)
        (self.root / "source.json").write_bytes(source)
        frame = self.invoke("java", "encode", source)
        raw = self.invoke("cpp", "measure", frame)
        rows = [json.loads(row) for row in raw.splitlines()]
        for field, value in (("check", "0"), ("objects", 1)):
            with self.subTest(field=field):
                damaged = [*rows[:-1], rows[-1] | {field: value}]
                with self.assertRaisesRegex(Failure, "observation"):
                    summarize(damaged, "cpp", args.codec, frame, source)
        with self.assertRaisesRegex(Failure, "observation_count"):
            summarize(rows[:-1], "cpp", args.codec, frame, source)

    def test_measurement_distinguishes_cold_warm_and_loop_cost(self):
        source = reference.encode(reference.message(42, 0, 0, "bytes", 1024))
        (self.root / "source.json").write_bytes(source)
        for writer, reader in [("cpp", "java"), ("java", "cpp")]:
            payload = self.invoke(writer, "encode", source)
            rows = self.invoke(reader, "measure", payload)
            records = [json.loads(row) for row in rows.splitlines()]
            operations = (("loop", "encode", "encode_reuse", "decode", "validate", "read_fields") if args.codec in ("K05", "K06")
                          else ("loop", "encode", "encode_reuse", "decode"))
            for operation in operations:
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
