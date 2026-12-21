"""Verify MQTT receipt boundaries and lifecycle with a private Mosquitto broker."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

from test_transport_agents import protobuf_request

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from check_transport import verify_attempt  # noqa: E402
from interaction.peer import group  # noqa: E402
from interaction.t01 import PollAttempt, read, rows  # noqa: E402


class MqttTransport(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)

    def attempt(self, **options):
        defaults = dict(adapter="T10", qos=1, seconds=2, rate=2, warmup=1, drain=5, cooldown=0)
        return PollAttempt(self.directory, args.cpp, args.jar, **(defaults | options))

    def keep(self, attempt):
        result = read(attempt.path, "result.json")
        broker = read(attempt.path, "broker.json")
        self.assertTrue(result["clean"] and broker["clean"], result)
        self.assertFalse(attempt.work.exists())
        self.assertFalse(attempt.quarantined())
        self.assertFalse(group(broker["pid"]))
        if args.evidence:
            shutil.copytree(attempt.path, args.evidence / attempt.attempt_id)

    def client(self, attempt, action, role, topic, *options):
        folder = attempt.work / "tls"
        credentials = ["--cert", role + ".pem", "--key", role + ".key"] if role else []
        qos = attempt.plan["manifest"]["plan"]["settings"]["transport"]["mqtt_qos"]
        command = [str(args.clients / ("mosquitto_" + action)), "--host", "127.0.0.1",
                   "--port", str(attempt.broker.port), "--cafile", "ca.pem", "-V", "mqttv311",
                   *credentials, "-q", str(qos), "-t", topic, *options]
        return command, folder

    def publish(self, attempt, role, topic, data):
        command, folder = self.client(attempt, "pub", role, topic, "-s")
        return subprocess.run(command, cwd=folder, input=data, capture_output=True, timeout=7)

    def receive(self, attempt, role, topic, *, count=1, seconds=4, output_format=None):
        output = ["-F", output_format] if output_format else ["-N"]
        command, folder = self.client(attempt, "sub", role, topic, "-C", str(count), "-W", str(seconds), *output)
        actor = subprocess.Popen(command, cwd=folder, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.addCleanup(actor.wait)
        self.addCleanup(lambda: actor.kill() if actor.poll() is None else None)
        time.sleep(0.35)
        return actor

    def stop_agents(self, attempt):
        attempt._both("stop", "stopped")
        for peer in attempt.peers.values():
            self.assertEqual(peer.process.wait(timeout=4), 0)

    def test_all_qos_deliver_one_hundred_unique_events_and_commands(self):
        for qos in (0, 1, 2):
            for direction in ("cpp_to_java", "java_to_cpp"):
                with self.subTest(qos=qos, direction=direction):
                    attempt = self.attempt(qos=qos, direction=direction, seconds=10, rate=10, drain=12)
                    result = attempt.execute()
                    self.keep(attempt)
                    self.assertEqual(result["status"], "complete", result)
                    report = verify_attempt(attempt.path)
                    self.assertEqual([report[key] for key in ("planned", "delivered", "acknowledged")], ["100"] * 3)
                    self.assertEqual(report["duplicates"], "0")
                    metrics = read(attempt.path, "summary.json")["broker"]
                    self.assertEqual(int(metrics["request_broker_ack"]["count"]) > 0, qos > 0)
                    self.assertEqual(int(metrics["response_broker_ack"]["count"]) > 0, qos > 0)

    def test_broker_confirmation_does_not_apply_commands_without_consumer(self):
        attempt = self.attempt(direction="java_to_cpp")
        with attempt:
            attempt.prepare()
            provider = attempt.peers["java"]
            provider.send("start")
            provider.started(time.monotonic() + 4)
            time.sleep(1.3)
            request = attempt.broker.topic + "/cpp/to-java/1"
            sent = self.publish(attempt, "cpp", request, protobuf_request(attempt.attempt_id))
            self.assertEqual(sent.returncode, 0, sent.stderr)
            time.sleep(1)
            self.stop_agents(attempt)
            logs = rows(attempt.work / "java/handler.jsonl")
            self.assertEqual(len(logs), 1)
            self.assertEqual(logs[0]["commands"], 1)
            self.assertEqual(logs[0].get("result_id"), None)
            self.assertFalse(logs[0]["applied"])
            self.assertGreater(int(logs[0]["response_broker_ack_ns"]), 0)
            shutil.copyfile(attempt.work / "java/handler.jsonl", attempt.path / "handler.jsonl")
            attempt.stop("no_consumer")
        self.keep(attempt)

    def test_namespace_rejects_unauthenticated_clients_and_foreign_topics(self):
        attempt = self.attempt()
        foreign = self.attempt()
        with attempt:
            attempt.prepare()
            unrelated = attempt.broker.topic.replace(attempt.attempt_id, "00000000-0000-7000-8000-000000000001")
            invalid = self.publish(attempt, "", attempt.broker.topic + "/cpp/to-java/1", b"test")
            self.assertNotEqual(invalid.returncode, 0)
            with foreign:
                foreign.prepare()
                self.assertNotEqual(foreign.plan["manifest"]["study_id"], attempt.plan["manifest"]["study_id"])
                forbidden_topic = attempt.broker.topic + "/cpp/to-java/1"
                command, directory = self.client(attempt, "pub", "cpp", forbidden_topic, "-s")
                for option, name in (("--cert", "cpp.pem"), ("--key", "cpp.key")):
                    command[command.index(option) + 1] = str(foreign.work / "tls" / name)
                denied = subprocess.run(command, cwd=directory, input=b"foreign", capture_output=True, timeout=7)
                self.assertNotEqual(denied.returncode, 0)
                self.stop_agents(foreign)
                foreign.stop("foreign_certificate_checked")
            self.keep(foreign)
            forbidden = self.receive(attempt, "cpp", unrelated + "/java/to-cpp/1", seconds=2)
            self.publish(attempt, "java", unrelated + "/java/to-cpp/1", b"foreign")
            contents, _ = forbidden.communicate(timeout=5)
            self.assertEqual(contents, b"")
            self.assertNotEqual(forbidden.returncode, 0)

            expected = attempt.broker.topic + "/java/to-cpp/1"
            control = self.receive(attempt, "cpp", expected)
            self.publish(attempt, "cpp", expected, b"wrong-role")
            published = self.publish(attempt, "java", expected, b"allowed")
            self.assertEqual(published.returncode, 0, published.stderr)
            contents, err = control.communicate(timeout=6)
            self.assertEqual(control.returncode, 0, err)
            self.assertEqual(contents, b"allowed")
            self.stop_agents(attempt)
            attempt.stop("acl_checked")
        self.keep(attempt)

    def test_frame_limits_and_invalid_inputs_leave_handler_available(self):
        attempt = self.attempt()
        with attempt:
            attempt.prepare()
            for sequence, body in enumerate((b"", b"\x08", protobuf_request(attempt.attempt_id, version=2),
                                             protobuf_request(attempt.attempt_id, 1048577)), 1):
                self.publish(attempt, "cpp", f"{attempt.broker.topic}/cpp/to-java/{sequence}", body)
            name = attempt.broker.topic + "/java/to-cpp/+"
            subscriber = self.receive(attempt, "cpp", name, count=2)
            for sequence, length in ((1, 0), (1, 1048576)):
                outcome = self.publish(attempt, "cpp", f"{attempt.broker.topic}/cpp/to-java/{sequence}",
                                       protobuf_request(attempt.attempt_id, length))
                self.assertEqual(outcome.returncode, 0, outcome.stderr)
            payloads, errors = subscriber.communicate(timeout=7)
            self.assertEqual(subscriber.returncode, 0, errors)
            self.assertTrue(payloads)
            self.stop_agents(attempt)
            valid = rows(attempt.work / "java/handler.jsonl")
            self.assertEqual([row["request_bytes"] for row in valid], [str(len(protobuf_request(attempt.attempt_id))), "1048576"])
            shutil.copyfile(attempt.work / "java/handler.jsonl", attempt.path / "handler.jsonl")
            attempt.stop("bounds_checked")
        self.keep(attempt)

    def test_lost_reply_duplicates_the_id_without_a_second_effect(self):
        attempt = self.attempt(fault="after", drain=14)
        result = attempt.execute()
        self.keep(attempt)
        self.assertEqual(result["status"], "failed", result)
        summary = read(attempt.path, "summary.json")
        self.assertEqual(summary["report"]["acknowledged"], "4")
        self.assertEqual(summary["report"]["duplicates"], "1")
        trace = [row for row in rows(attempt.path / "polls.jsonl") if row.get("event_id") == "1-1"]
        self.assertEqual([row["event_send_index"] for row in trace], [0, 1])
        self.assertEqual(len({row["event_sha256"] for row in trace}), 1)

    def test_reordered_snapshots_keep_the_matching_response_topic(self):
        attempt = self.attempt(qos=2)
        with attempt:
            attempt.prepare()
            name = attempt.broker.topic + "/java/to-cpp/+"
            subscriber = self.receive(attempt, "cpp", name, count=2, output_format="%t")
            body = protobuf_request(attempt.attempt_id)
            snapshot = 4 + len(b"lab") + 2 + len(attempt.attempt_id) + 1
            self.assertEqual(body[snapshot - 1:snapshot + 1], b"\x20\x01")
            for sequence in (2, 1):
                topic = f"{attempt.broker.topic}/cpp/to-java/{sequence}"
                frame = body[:snapshot] + bytes([sequence]) + body[snapshot + 1:]
                outcome = self.publish(attempt, "cpp", topic, frame)
                self.assertEqual(outcome.returncode, 0, outcome.stderr)
            topics, errors = subscriber.communicate(timeout=7)
            self.assertEqual(subscriber.returncode, 0, errors)
            self.assertEqual(topics.decode().splitlines(), [name[:-1] + str(i) for i in (2, 1)])
            self.stop_agents(attempt)
            trace = attempt.work / "java/handler.jsonl"
            self.assertEqual([row["snapshot"] for row in rows(trace)], ["2", "1"])
            shutil.copyfile(trace, attempt.path / "handler.jsonl")
            attempt.stop("reordered_snapshots_checked")
        self.keep(attempt)

    def test_command_redelivery_returns_result_without_a_second_effect(self):
        attempt = self.attempt(qos=2, direction="java_to_cpp", fault="discard_command_result")
        result = attempt.execute()
        self.keep(attempt)
        report = read(attempt.path, "report.json")
        sender = read(attempt.path, "sender.json")
        self.assertEqual(sender["commands"], 4, result)
        self.assertEqual(report["acknowledged"], "4")
        self.assertEqual(report["duplicates"], "1")
        index = read(attempt.path / "cpp", "index.json")
        deliveries = [row for block in index["blocks"] for row in rows(attempt.path / "cpp" / block["name"])
                      if row["correlation_id"] == "1-1"]
        self.assertEqual([(row["send_index"], row["duplicate"]) for row in deliveries], [(0, False), (1, True)])
        self.assertEqual(len({row["payload_sha256"] for row in deliveries}), 1)

    def test_slow_consumer_exposes_bounded_queue_and_overflow(self):
        attempt = self.attempt(qos=0, seconds=1, rate=1000, drain=45, fault="slow_reader")
        result = attempt.execute()
        self.keep(attempt)
        self.assertEqual(result["status"], "complete", result)
        report = verify_attempt(attempt.path)
        totals = read(attempt.path, "summary.json")
        self.assertEqual(totals["queue_peak"], 512)
        self.assertGreater(int(report["unsent"]), 0)
        self.assertEqual(report["submitted"], report["acknowledged"])

    def test_broker_loss_cancel_and_new_clean_session(self):
        attempt = self.attempt()

        def terminate_broker():
            if attempt.phase == "measuring" and attempt.broker.process.poll() is None:
                attempt.broker.stop()
            return False

        result = attempt.execute(terminate_broker)
        self.keep(attempt)
        self.assertEqual((result["status"], result["reason"]), ("failed", "broker_exit"), result)
        interrupted = self.attempt(generation=2)
        result = interrupted.execute(lambda: interrupted.phase == "warming_up")
        self.keep(interrupted)
        self.assertEqual(result["status"], "cancelled", result)
        restarted = self.attempt(generation=3)
        result = restarted.execute()
        self.keep(restarted)
        self.assertEqual(result["status"], "complete", result)
        self.assertNotEqual(attempt.broker.topic, restarted.broker.topic)
        self.assertEqual(verify_attempt(restarted.path)["duplicates"], "0")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--cpp", type=Path, required=True)
    parser.add_argument("--jar", type=Path, required=True)
    parser.add_argument("--clients", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, default=os.environ.get("KOHMAR_MQTT_EVIDENCE"))
    args, cases = parser.parse_known_args()
    unittest.main(argv=[__file__, *cases], verbosity=2)
