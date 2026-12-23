"""Integration with both executables. No firewall, devices, service DB or broker."""

import argparse
import hashlib
import json
import os
import signal
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

from interaction.executor import LocalAttempt, Window  # noqa: E402
from interaction.peer import Failure, Peer  # noqa: E402


class Agents(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def attempt(self, **kwargs):
        return LocalAttempt(self.root, args.cpp.resolve(), args.jar.resolve(), **kwargs)

    def verify(self, run, state, reason):
        result = json.loads((run.path / "result.json").read_bytes())
        self.assertEqual((result["status"], result["reason"]), (state, reason))
        self.assertTrue(result["last_phase"])
        self.assertTrue(result["clean"])
        self.assertFalse((run.path / "work").exists())
        self.assertFalse(run.quarantined())
        for role, pid in result["processes"].items():
            with self.assertRaises(ProcessLookupError, msg=role):
                os.killpg(pid, 0)
        for side in ("before", "after"):
            data = json.loads((run.path / f"{side}.json").read_bytes())
            self.assertEqual(data["attempt_id"], run.attempt_id)
            self.assertEqual(data["snapshot"], side)
            for k in ("revision", "source_sha256", "compiler", "flags", "java", "qt", "cpu", "os", "affinity",
                      "memory", "numa", "cgroup", "virtualization", "background", "network", "issues", "artifacts"):
                self.assertIn(k, data)
            self.assertEqual(len(data["source_sha256"]), 64)
            for role, path in (("java", args.jar), ("cpp", args.cpp)):
                self.assertEqual(data["artifacts"][role], hashlib.sha256(path.read_bytes()).hexdigest())
        for file in run.path.glob("*"):
            if file.is_file():
                text = file.read_text()
                for secret in (str(Path.home()), str(self.root), "SECRET-CANARY", "PRIVATE KEY", "password=", run.nonce):
                    self.assertNotIn(secret, text)
        return result

    def test_boundaries_exclude_warmup_and_deadline(self):
        window = Window(100, 25, 50, 10, 5)
        self.assertEqual([window.phase(n) for n in (99, 100, 124, 125, 174, 175, 184, 185, 189, 190)],
                         ["ready", "warmup", "warmup", "measure", "measure", "drain", "drain", "cooldown", "cooldown", "done"])
        with self.assertRaises(ValueError):
            Window(1, 0, 0, 0, 0)

    def test_both_agents_accept_the_contract_plan_limit_and_reject_one_extra_byte(self):
        run = self.attempt()
        limit = 4 << 20
        for role, binary in (("cpp", args.cpp), ("java", args.jar)):
            for size in (limit, limit + 1):
                with self.subTest(role=role, size=size):
                    content = b"{}" + b" " * (size - 2)
                    (self.root / "plan.json").write_bytes(content)
                    identity = (run.attempt_id, "1", hashlib.sha256(content).hexdigest())
                    peer = Peer(role, binary.resolve(), run.java, self.root, identity, 30, 10)
                    try:
                        until = time.monotonic() + 10
                        if size == limit:
                            peer.ready(until, "echo")
                            peer.send("stop")
                            self.assertEqual(peer.receive(until), "stopped")
                        else:
                            with self.assertRaisesRegex(Failure, "agent_exit"):
                                peer.ready(until, "echo")
                    finally:
                        peer.close()

    def test_distinct_processes_replay_lost_start_once(self):
        run = self.attempt()
        os.environ["KOHMAR_TEST_SECRET"] = "SECRET-CANARY"
        self.addCleanup(os.environ.pop, "KOHMAR_TEST_SECRET")
        run.execute()
        result = self.verify(run, "complete", "ok")
        self.assertEqual(len(set(result["processes"].values())), 2)
        self.assertNotIn(os.getpid(), result["processes"].values())
        self.assertEqual(result["last_phase"], "validating")
        for role in ("cpp", "java"):
            report = result["agents"][role]
            self.assertEqual(report["sent"], 5)
            self.assertEqual(report["received"], 5)
            self.assertEqual(report["verified"], 5)
            self.assertEqual(report["plan"], result["plan"])
            self.assertGreater(report["resolution_ns"], 0)
        self.assertEqual(result["agents"]["cpp"]["sent_hash"], result["agents"]["java"]["received_hash"])
        self.assertNotEqual(result["agents"]["cpp"]["sent_hash"], result["agents"]["cpp"]["received_hash"])
        self.assertEqual(result["agents"]["java"]["sent_hash"], result["agents"]["cpp"]["received_hash"])
        self.assertEqual(run.execute(), result)
        self.assertEqual(len(list(self.root.glob("*/result.json"))), 1)
        other = self.attempt()
        self.assertFalse(other.accepts(result))
        self.assertFalse(self.attempt(attempt_id=run.attempt_id, generation=2).accepts(result))

    def test_repeated_and_stale_controls_are_fenced_before_work(self):
        run = self.attempt()
        with run:
            run.prepare()
            run.start()
            for peer in run.peers.values():
                self.assertEqual(peer.replay(), peer.last)
                for field in (0, 1, 2, 3, 4):
                    self.assertEqual(peer.probe(field), "reject")
            self.assertEqual(run.status(), {"cpp": "running", "java": "running"})
            run.drop_data()
            self.assertEqual(run.status(), {"cpp": "disconnected", "java": "disconnected"})
            run.stop("data_lost")
        self.verify(run, "failed", "data_lost")

    def test_cancel_before_barrier_during_measurement_and_during_publication(self):
        for phase in ("preparing", "measuring", "writing"):
            with self.subTest(phase=phase):
                run = self.attempt()
                run.execute(lambda run=run, phase=phase: run.phase == phase)
                self.assertEqual(self.verify(run, "cancelled", "cancelled")["last_phase"], phase)

    def test_agent_death_and_freeze_do_not_stop_another_attempt(self):
        survivor = self.attempt()
        with survivor:
            survivor.prepare()
            for sig, reason in ((signal.SIGKILL, "agent_exit"), (signal.SIGSTOP, "idle_timeout")):
                run = self.attempt(idle_s=0.7)
                sent = False

                def interrupt(run=run, sig=sig):
                    nonlocal sent
                    if run.phase == "measuring" and not sent:
                        sent = True
                        os.kill(run.peers["cpp"].pid, sig)
                    return False

                run.execute(interrupt)
                self.assertEqual(self.verify(run, "failed", reason)["last_phase"], "measuring")
                self.assertEqual(survivor.status(), {"java": "ready", "cpp": "ready"})
            survivor.stop("cancelled")
        self.verify(survivor, "cancelled", "cancelled")

    def test_local_lease_expires_without_controller_heartbeat(self):
        run = self.attempt(lease_s=3)
        with run:
            run.prepare()
            run.start()
            for peer in run.peers.values():
                self.assertNotEqual(peer.process.wait(timeout=5), 0)
            run.stop("lease_expired")
        self.verify(run, "failed", "lease_expired")

    def test_missing_first_start_is_retransmitted_with_identity(self):
        write = Peer._write
        removed = []

        def loss(peer, request):
            if peer.role == "cpp" and " start " in request:
                removed.append(request)
                if len(removed) == 1:
                    return
            write(peer, request)

        run = self.attempt(idle_s=1)
        with run:
            run.prepare()
            # Control retransmission is independent of the echo sampling deadline.
            with patch.object(Peer, "_write", loss):
                run.start()
            self.assertEqual(run.status(), {"cpp": "running", "java": "running"})
            run._both("stop", "stopped")
            run.stop("ok")
        self.verify(run, "complete", "ok")
        self.assertEqual(len(removed), 2)
        self.assertEqual(removed[0], removed[1])

    def test_control_survives_peer_socket_loss_on_next_sample(self):
        run = self.attempt()
        with run:
            run.prepare()
            run.start()
            peer = run.peers["java"]
            peer.send("drop")
            self.assertEqual(peer.receive(run.deadline), "disconnected")
            with self.assertRaisesRegex(Failure, "data_lost"):
                run._both("warm", "running")
            self.assertEqual(run.status(), {"cpp": "disconnected", "java": "disconnected"})
            run.stop("data_lost")
        self.verify(run, "failed", "data_lost")

    def test_wrong_protocol_fails_before_load(self):
        line = Peer._line

        def incompatible(peer, until):
            return line(peer, until).replace(" 1 echo ", " 2 echo ")

        run = self.attempt()
        with patch.object(Peer, "_line", incompatible):
            run.execute()
        result = self.verify(run, "failed", "handshake")
        self.assertEqual(result["last_phase"], "preparing")
        self.assertEqual(result["agents"], {})

    def test_without_exit_proof_reuse_is_blocked_until_inspection(self):
        close = Peer.close

        def unproven(peer):
            close(peer)
            return False

        run = self.attempt()
        with patch.object(Peer, "close", unproven):
            result = run.execute()
        self.assertFalse(result["clean"])
        self.assertTrue(run.quarantined())
        self.assertEqual(result["reason"], "cleanup_unproven")
        with self.assertRaisesRegex(Failure, "quarantined"):
            run.execute()
        self.assertTrue(run.reconcile())
        self.assertFalse(run.quarantined())
        self.assertFalse(run.work.exists())

    def test_release_requires_proven_group_exit(self):
        run = self.attempt()
        with run:
            run.prepare()
            self.assertTrue(run.quarantined())
            with self.assertRaises(FileExistsError):
                with self.attempt(attempt_id=run.attempt_id):
                    self.fail("overlapping lease")
            run.stop("cancelled")
        self.verify(run, "cancelled", "cancelled")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--cpp", type=Path, required=True)
    parser.add_argument("--jar", type=Path, required=True)
    args, remaining = parser.parse_known_args()
    unittest.main(argv=[sys.argv[0], *remaining], verbosity=2)
