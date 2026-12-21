"""Controlled interventions on participants belonging to one synthetic attempt."""

import os
import subprocess
import time

from .executor import store
from .peer import Failure


def interrupt_participant(attempt, origin_ns, warmup):
    request = attempt.plan["manifest"]["request"]
    profile = request["fault_profile"]
    if profile == "none" or attempt.plan["attempt_number"] != 1:
        return
    _, target, phase = profile.split("_")
    planned_ns = warmup * 10**9 // (2 if phase == "before" else 1)
    if time.monotonic_ns() - origin_ns < planned_ns:
        return
    peer = attempt.peers["cpp"]
    peer.send("progress")
    confirmed, dropped = map(int, peer.receive(min(attempt.deadline, time.monotonic() + attempt.idle)).split())
    if phase == "after" and confirmed == 0:
        return
    if phase == "before" and confirmed != 0:
        raise Failure("fault_boundary")
    observed_ns = time.monotonic_ns()
    actual_ns = observed_ns - origin_ns
    store(attempt.path, "fault.json", {"target": target, "phase": phase, "planned_ns": planned_ns,
                                    "actual_ns": actual_ns, "deviation_ns": actual_ns - planned_ns,
                                    "stand_monotonic_ns": observed_ns,
                                    "confirmed": confirmed, "dropped": dropped,
                                    "attempt_id": attempt.attempt_id, "generation": attempt.generation})
    if target == "coordinator":
        if not attempt.coordinator_process:
            raise Failure("coordinator_boundary")
        store(attempt.path, "events.json", attempt.events)
        os._exit(79)
    if target == "broker":
        if not attempt.broker.stop():
            raise Failure("cleanup_unproven")
    else:
        process = attempt.peers[target].process
        process.terminate()
        try:
            process.wait(1)
        except subprocess.TimeoutExpired:
            raise Failure("fault_stop_unproven") from None
    raise Failure("interrupted")
