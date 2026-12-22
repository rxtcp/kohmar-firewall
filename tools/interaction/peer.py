"""Local Linux process boundary for the stand's trusted agent executables."""

import hashlib
import os
import select
import signal
import subprocess
import time
from pathlib import Path


class Failure(Exception):
    """Stable reason for an interrupted attempt."""


FD_COUNT_IN_STAT = Path("/proc/self/fd").stat().st_size > 0

JAVA_FLAGS = ["-Xmx40m", "-Xms8m", "-XX:ActiveProcessorCount=2", "-XX:MaxMetaspaceSize=48m",
              "-XX:CompressedClassSpaceSize=16m", "-XX:ReservedCodeCacheSize=32m", "-XX:+UseSerialGC",
              "-XX:-UsePerfData", "-Xss512k", "-XX:ErrorFile=/dev/null", "-Djava.io.tmpdir=."]
DROP_CAPS = ["/usr/bin/setpriv", "--inh-caps=-all", "--ambient-caps=-all", "--"]


def group(pid):
    """Include adopted children as long as they remain in the agent process group."""
    found = []
    for proc in Path("/proc").iterdir():
        if not proc.name.isdecimal():
            continue
        try:
            if os.getpgid(int(proc.name)) == pid:
                found.append(proc)
        except ProcessLookupError:
            continue
    return found


def process_identity(pid):
    try:
        fields = Path(f"/proc/{pid}/stat").read_text().rsplit(") ", 1)[1].split()
    except FileNotFoundError:
        return None
    return None if fields[0] == "Z" else {"pid": pid, "start_ticks": fields[19]}


def thread_switches(member):
    total = 0
    for thread in (member / "task").iterdir():
        try:
            for line in (thread / "status").read_text().splitlines():
                if line.startswith("voluntary_ctxt_switches:"):
                    total += int(line.split()[-1])
                    break
        except FileNotFoundError:
            continue
    return total


def resources(peers, work, *, measure_idle=False, measure_descriptors=False):
    members = [(peer.pid, p) for peer in peers for p in group(peer.pid)]
    if len(members) > 8:
        raise Failure("process_limit")
    rss = 0
    files = 0
    by_pid = {}
    for pid, member in members:
        try:
            resident = int((member / "statm").read_text().split()[1]) * os.sysconf("SC_PAGE_SIZE")
            rss += resident
            ticks = (member / "stat").read_text().rsplit(") ", 1)[1].split()
            sample = by_pid.setdefault(str(pid), dict(rss=0, cpu_ns=0))
            sample["rss"] += resident
            sample["cpu_ns"] += (int(ticks[11]) + int(ticks[12])) * 10**9 // os.sysconf("SC_CLK_TCK")
            if measure_idle:
                sample["voluntary_switches"] = sample.get("voluntary_switches", 0) + thread_switches(member)
            # Linux 6.2+ reports the open descriptor count even during exec/exit,
            # when enumerating the directory can fail for a short-lived peer.
            descriptors = member / "fd"
            opened = descriptors.stat().st_size if FD_COUNT_IN_STAT else len(list(descriptors.iterdir()))
            files += opened
            if measure_descriptors:
                sample["descriptors"] = sample.get("descriptors", 0) + opened
        except (FileNotFoundError, ProcessLookupError):
            raise Failure("agent_exit") from None
    if rss > 512 * 1024**2:
        raise Failure("memory_limit")
    if files > 128:
        raise Failure("file_limit")
    size = sum(p.stat().st_size for p in work.rglob("*") if p.is_file())
    if size > 512 * 1024**2:
        raise Failure("disk_limit")
    return {"rss": rss, "files": files, "processes": len(members), "disk": size, "groups": by_pid}


class ProcessGroup:
    def __init__(self, role, artifact, java, directory, arguments, lease, *, private=False, native_access=False, check_jni=False,
                 drop_caps=False, file_limit=64, address_mib=None):
        access = ["--enable-native-access=ALL-UNNAMED"] if native_access else []
        access += ["-Xcheck:jni"] if check_jni else []
        bundled = artifact.parent / "agent-libs/native"
        if role == "java" and native_access and bundled.is_dir():
            access.append(f"-Djava.library.path={bundled}")
        heap = ["-Xmx128m"] if lease > 120 else []
        binary = [str(artifact)] if role == "cpp" else [java, *JAVA_FLAGS, *heap, *access, "-jar", str(artifact)]
        cpus = ",".join(map(str, sorted(os.sched_getaffinity(0))[:2]))
        limit = address_mib or (1024 if role == "java" or (directory / "device.key").is_file() else 384)
        # ASan reserves shadow address space. Keep the resident memory budget in diagnostic builds.
        diagnostic = role == "cpp" and b"libasan.so" in subprocess.check_output(
            ["/usr/bin/readelf", "-d", str(artifact)], timeout=5)
        address_space = [] if diagnostic else [f"--as={limit * 1024**2}"]
        command = ["/usr/bin/taskset", "-c", cpus, "/usr/bin/prlimit", *address_space,
                   f"--nofile={file_limit}", "--core=0", f"--cpu={lease}", "--fsize=268435456", "--",
                   *binary, *arguments]
        if drop_caps:
            command = [*DROP_CAPS, *command]
        self.process = subprocess.Popen(command, start_new_session=True, cwd=directory, bufsize=0,
                                        umask=0o077 if private else -1,
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=None if diagnostic or check_jni else subprocess.DEVNULL,
                                        env={"LANG": "C", "MALLOC_ARENA_MAX": "2", "PATH": "/usr/bin:/bin"})
        self.pid = self.process.pid
        # The native agent joins the call thread and closes its journal before exiting.
        self.grace = 1.2 if native_access else 0.1

    def close(self):
        # The child is session leader. A reaped leader alone does not prove that the group is gone.
        self.process.stdin.close()
        for sig, timeout in ((None, self.grace), (signal.SIGTERM, 0.2), (signal.SIGKILL, 1.0)):
            if sig:
                try:
                    os.killpg(self.pid, sig)
                except ProcessLookupError:
                    pass
            try:
                self.process.wait(timeout)
            except subprocess.TimeoutExpired:
                continue
            if not group(self.pid):
                break
        self.process.stdout.close()
        return self.process.poll() is not None and not group(self.pid)


class Peer(ProcessGroup):
    def __init__(self, role, artifact, java, directory, identity, lease, idle, *, private=False, native_access=False, check_jni=False,
                 drop_caps=False, file_limit=64, address_mib=None):
        super().__init__(role, artifact, java, directory, [*identity, str(lease)], lease,
                         private=private, native_access=native_access, check_jni=check_jni, drop_caps=drop_caps,
                         file_limit=file_limit, address_mib=address_mib)
        self.initialize(role, identity, idle)

    def initialize(self, role, identity, idle):
        self.role = role
        self.idle = idle
        self.prefix = "1 " + " ".join(identity) + " "
        self.sequence = 0
        self.cancelled = lambda: False
        self.request = self.last = self.previous_reply = ""
        self.buffer = bytearray()
        self.sent = hashlib.sha256()
        self.received = hashlib.sha256()

    def _line(self, until):
        while b"\n" not in self.buffer:
            delay = until - time.monotonic()
            if self.cancelled():
                raise Failure("cancelled")
            if delay <= 0:
                raise Failure("idle_timeout")
            if not select.select([self.process.stdout], [], [], min(0.1, delay))[0]:
                continue
            data = self.process.stdout.read(1024)
            if not data:
                raise Failure("agent_exit")
            self.buffer.extend(data)
            if len(self.buffer) > 2048:
                raise Failure("control_limit")
        line, _, self.buffer = self.buffer.partition(b"\n")
        return line.decode("ascii")

    def ready(self, until, capability):
        greeting = self._line(until)
        head = self.prefix + f"0 {self.role} 1 {capability} {self.pid} "
        if not greeting.startswith(head):
            raise Failure("handshake")
        self.port, self.resolution = map(int, greeting[len(head):].split())
        listener = "cpp" if capability == "echo" else "java"
        expects_port = capability not in ("T06", "T07", "T08", "T09", "T11", "T12", "T13") and self.role == listener
        if self.resolution <= 0 or not (0 <= self.port <= 65535) or (self.port > 0) != expects_port:
            raise Failure("capability")

    def _write(self, request):
        frame = (request + "\n").encode("ascii")
        if len(frame) > 513:
            raise Failure("control_limit")
        try:
            if self.process.stdin.write(frame) != len(frame):
                raise Failure("agent_exit")
        except BrokenPipeError:
            raise Failure("agent_exit") from None

    def send(self, command, argument="-"):
        self.sequence += 1
        self.key = self.prefix + str(self.sequence) + " "
        self.request = self.key + command + " " + argument
        self._write(self.request)

    def receive(self, until):
        reply = self._line(until)
        # A delayed original can precede the reply to the command following a retry.
        if reply == self.previous_reply and not reply.startswith(self.key):
            reply = self._line(until)
        if not reply.startswith(self.key):
            raise Failure("stale_reply")
        self.previous_reply = reply
        self.last = reply[len(self.key):]
        return self.last

    def started(self, until):
        try:
            return self.receive(min(until, time.monotonic() + self.idle / 2))
        except Failure as error:
            if str(error) != "idle_timeout" or time.monotonic() >= until:
                raise
            self._write(self.request)
            return self.receive(until)

    def replay(self):
        self._write(self.request)
        return self.receive(time.monotonic() + self.idle)

    def probe(self, field):
        parts = self.request.split()
        parts[field] = "stale"
        self._write(" ".join(parts))
        return self._line(time.monotonic() + self.idle)

    def record(self, nonce):
        for role, digest in (("java", self.sent if self.role == "java" else self.received),
                             ("cpp", self.sent if self.role == "cpp" else self.received)):
            digest.update(hashlib.sha256((nonce + self.key + role).encode("ascii")).digest())
