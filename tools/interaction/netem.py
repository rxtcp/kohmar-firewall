"""Install a bounded queue discipline in an attempt's private Linux network namespace."""

import json
import os
from pathlib import Path
import subprocess
import time

from .executor import store
from .peer import DROP_CAPS, Failure


def command(*args):
    try:
        return subprocess.run(args, check=True, capture_output=True, timeout=2).stdout
    except (OSError, subprocess.SubprocessError) as error:
        raise Failure("network_unavailable") from error


def scope(parent):
    if os.geteuid() == 0 or not parent or os.readlink("/proc/self/ns/net") == parent:
        raise Failure("network_not_isolated")
    if not os.access(DROP_CAPS[0], os.X_OK):
        raise Failure("network_unavailable")
    if [link["ifname"] for link in json.loads(command("ip", "-j", "link", "show"))] != ["lo"]:
        raise Failure("network_not_isolated")
    command("ip", "link", "set", "dev", "lo", "up")


def qdisc():
    return json.loads(command("tc", "-s", "-j", "qdisc", "show", "dev", "lo"))


def probe(parent):
    scope(parent)
    command("tc", "qdisc", "add", "dev", "lo", "root", "handle", "1:", "netem", "delay", "1ms")
    working = any(item["kind"] == "netem" for item in qdisc())
    command("tc", "qdisc", "del", "dev", "lo", "root", "handle", "1:")
    return working and not any(item["kind"] == "netem" for item in qdisc())


class NetworkFault:
    def __init__(self, path, scenario, name, seed, warmup):
        self.path = Path(path)
        self.parameters = scenario["network_profiles"][name]
        self.start_ns = warmup * 10**9 + scenario["offset_after_warmup_ms"] * 10**6
        self.duration_ns = scenario["duration_ms"] * 10**6
        self.seed = int(seed) % (2**32 - 1) + 1
        self.active = False
        self.progress = (0, 0)
        self.report = {"profile": name, "parameters": self.parameters, "qdisc": "netem", "seed": self.seed,
                       "planned_start_ns": self.start_ns, "planned_duration_ns": self.duration_ns,
                       "applied": None, "restored": None, "first_recovered_ack": None}

    def prepare(self):
        scope(os.environ.get("KOHMAR_PARENT_NETNS"))
        self.report["before"] = qdisc()
        if any(item["kind"] != "noqueue" for item in self.report["before"]):
            raise Failure("network_not_isolated")

    def tick(self, origin_ns, acknowledged):
        elapsed_ns = time.monotonic_ns() - origin_ns
        self.progress = (elapsed_ns, acknowledged)
        if self.active and elapsed_ns >= self.report["applied"]["actual_ns"] + self.duration_ns:
            self.restore(origin_ns)
        elif self.report["applied"] is None and elapsed_ns >= self.start_ns and acknowledged > 0:
            self.apply(origin_ns)
        elif (self.report["restored"] and self.report["first_recovered_ack"] is None
              and acknowledged > self.report["restored"]["acknowledged"]):
            self.report["first_recovered_ack"] = {"actual_ns": elapsed_ns, "acknowledged": acknowledged,
                                                   "recovery_ns": elapsed_ns - self.report["restored"]["actual_ns"]}

    def apply(self, origin_ns):
        config = []
        if "delay_ms" in self.parameters:
            config += ["delay", str(self.parameters["delay_ms"]) + "ms"]
            if "jitter_ms" in self.parameters:
                config += [str(self.parameters["jitter_ms"]) + "ms", "distribution", "normal"]
        if "loss_percent" in self.parameters:
            config += ["loss", str(self.parameters["loss_percent"]) + "%"]
        if "rate_kbit" in self.parameters:
            config += ["rate", str(self.parameters["rate_kbit"]) + "kbit"]
        requested = time.monotonic_ns() - origin_ns
        command("tc", "qdisc", "add", "dev", "lo", "root", "handle", "1:", "netem", "limit", "256", *config,
                "seed", str(self.seed))
        self.active = True
        elapsed_ns = time.monotonic_ns() - origin_ns
        sample_ns, acknowledged = self.progress
        self.report["applied"] = {"actual_ns": elapsed_ns, "requested_ns": requested, "progress_sample_ns": sample_ns, "acknowledged": acknowledged,
                                  "deviation_ns": elapsed_ns - self.start_ns, "state": qdisc()}

    def restore(self, origin_ns):
        previous = qdisc()
        requested = time.monotonic_ns() - origin_ns
        command("tc", "qdisc", "del", "dev", "lo", "root", "handle", "1:")
        self.active = False
        elapsed_ns = time.monotonic_ns() - origin_ns
        sample_ns, acknowledged = self.progress
        self.report["restored"] = {"actual_ns": elapsed_ns, "requested_ns": requested, "progress_sample_ns": sample_ns, "acknowledged": acknowledged,
                                   "impact": previous, "state": qdisc()}

    def finish(self, origin_ns):
        if self.active:
            self.restore(origin_ns)
        if self.report["restored"]:
            self.report["clean"] = not any(item["kind"] == "netem" for item in self.report["restored"]["state"])
        else:
            self.report["clean"] = not self.active
        store(self.path, "network.json", self.report)
        return self.report["clean"]
