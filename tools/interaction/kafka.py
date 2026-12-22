"""Run a private single-node Kafka broker and KRaft controller."""

import base64
import ctypes
import os
from pathlib import Path, PurePosixPath
import secrets
import signal
import socket
import subprocess
import sys
import time
from zipfile import ZipFile

from .broker import Broker, start_ticks
from .executor import store
from .peer import DROP_CAPS, Failure, group

VERSION = "4.2.0"
RECORD_LIMIT = 1024**2 + 4096
BROKER_LIBRARIES = ("HdrHistogram-", "argparse4j-", "caffeine-", "commons-beanutils-", "commons-collections-", "commons-digester-",
                    "commons-lang3-", "commons-logging-", "commons-validator-", "jackson-annotations-", "jackson-core-",
                    "jackson-databind-", "jackson-dataformat-yaml-", "jopt-simple-", "jose4j-", "jspecify-",
                    "kafka-clients-", "kafka-coordinator-common-", "kafka-group-coordinator-", "kafka-metadata-",
                    "kafka-raft-", "kafka-server-", "kafka-share-coordinator-", "kafka-storage-", "kafka-tools-api-",
                    "kafka-transaction-coordinator-", "kafka_", "log4j-", "lz4-java-", "maven-artifact-",
                    "metrics-core-", "opentelemetry-proto-", "pcollections-", "plexus-utils-", "protobuf-java-",
                    "re2j-", "scala-library-", "scala-logging_", "scala-reflect-", "slf4j-api-", "snakeyaml-",
                    "snappy-java-", "zstd-jni-")
BROKER_LOGGING = """status = warn
appender.console.type = Console
appender.console.name = console
appender.console.layout.type = PatternLayout
appender.console.layout.pattern = [%d] %p %m (%c)%n
rootLogger.level = info
rootLogger.appenderRef.console.ref = console
"""


def broker_libraries(runtime):
    # The distribution also ships Connect, Streams and their HTTP stacks.
    return sorted(path for path in (runtime / "libs").glob("*.jar") if path.name.startswith(BROKER_LIBRARIES))


def broker_classpath(runtime):
    # Unpack bounded dependencies to stay within the study's shared descriptor limit.
    # Keep one classpath entry per dependency, in the distribution's filename order.
    # The benchmark ships JDK 25, so resolve multi-release resources for that runtime.
    root = Path("kafka-classpath")
    directories = []
    for path in broker_libraries(runtime):
        with ZipFile(path) as jar:
            entries = jar.infolist()
            if len(entries) > 8192 or path.stat().st_size > 16 * 1024**2:
                directories.append(str(path))
                continue
            target = root / path.stem
            directories.append(str(target))
            manifest = jar.read("META-INF/MANIFEST.MF").lower().replace(b"\r\n", b"\n")
            multi_release = b"multi-release: true" in manifest.split(b"\n\n", 1)[0].splitlines()
            versioned = []
            for entry in entries:
                if entry.is_dir():
                    continue
                name = entry.filename
                if name.startswith("META-INF/versions/"):
                    _, _, version, relative = name.split("/", 3)
                    resource = PurePosixPath(relative)
                    if resource.is_absolute() or ".." in resource.parts:
                        raise ValueError("Invalid Kafka dependency resource")
                    if multi_release and version.isdecimal() and 9 <= int(version) <= 25:
                        versioned.append((int(version), relative, entry))
                else:
                    jar.extract(entry, target)
            for _, name, entry in sorted(versioned, key=lambda version: version[0]):
                destination = target / name
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(jar.read(entry))
    return os.pathsep.join(directories)


class KafkaBroker:
    def __init__(self, runtime, directory, topic, java, *, drop_caps=False):
        self.runtime = runtime
        self.directory = directory
        self.topic = topic
        self.java = Path(java).resolve()
        self.process = None
        self.port = 0
        self.version = ""
        self.samples = []
        self.drop_caps = drop_caps

    @property
    def pid(self):
        return self.process.pid

    def start(self, startup_s=30):
        with socket.socket() as listener, socket.socket() as controller:
            for reserve in (listener, controller):
                reserve.bind(("127.0.0.1", 0))
            self.port = listener.getsockname()[1]
            control_port = controller.getsockname()[1]
        identity = self.directory / "kafka-identity.pem"
        with os.fdopen(os.open(identity, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as pem:
            pem.write((self.directory / "server.key").read_bytes())
            pem.write((self.directory / "server.pem").read_bytes())
        (self.directory / "kafka.properties").write_text(
            "process.roles=broker,controller\nnode.id=1\n"
            f"controller.quorum.voters=1@localhost:{control_port}\n"
            f"listeners=SSL://127.0.0.1:{self.port},CONTROLLER://127.0.0.1:{control_port}\n"
            f"advertised.listeners=SSL://localhost:{self.port}\n"
            "controller.listener.names=CONTROLLER\ninter.broker.listener.name=SSL\n"
            "listener.security.protocol.map=SSL:SSL,CONTROLLER:SSL\nssl.client.auth=required\n"
            "ssl.enabled.protocols=TLSv1.3\nssl.protocol=TLSv1.3\n"
            "ssl.keystore.type=PEM\nssl.keystore.location=kafka-identity.pem\n"
            "ssl.truststore.type=PEM\nssl.truststore.location=ca.pem\n"
            "auto.create.topics.enable=false\nnum.partitions=1\ndefault.replication.factor=1\n"
            "offsets.topic.replication.factor=1\noffsets.topic.num.partitions=1\n"
            "transaction.state.log.replication.factor=1\ntransaction.state.log.min.isr=1\n"
            "num.network.threads=1\nnum.io.threads=2\nnum.recovery.threads.per.data.dir=1\n"
            "group.initial.rebalance.delay.ms=0\nlog.dirs=kafka-data\nlog.flush.interval.messages=1\n"
            "log.cleaner.dedupe.buffer.size=8388608\nlog.cleaner.io.buffer.size=1048576\n"
            f"message.max.bytes={RECORD_LIMIT}\nreplica.fetch.max.bytes={RECORD_LIMIT}\n"
        )
        cluster = base64.urlsafe_b64encode(secrets.token_bytes(16)).decode("ascii").rstrip("=")
        log = self.directory / "kafka.log"
        command = [sys.executable, "-B", "-m", "interaction.kafka", str(os.getpid()), str(self.runtime), cluster]
        if self.drop_caps:
            command = [*DROP_CAPS, *command]
        env = {
            "JAVA_HOME": str(self.java.parents[1]), "PATH": f"{self.java.parent}:/usr/bin:/bin", "LANG": "C.UTF-8",
            "PYTHONPATH": str(Path(__file__).resolve().parents[1]),
        }
        with log.open("wb") as stream:
            self.process = subprocess.Popen(command, cwd=self.directory, stdin=subprocess.DEVNULL, stdout=stream,
                                            stderr=subprocess.STDOUT, start_new_session=True, umask=0o077, env=env)
        store(self.directory, "broker-owner.json", {"pid": self.pid, "start_ticks": start_ticks(self.pid)})
        until = time.monotonic() + startup_s
        while time.monotonic() < until and self.process.poll() is None:
            data = log.read_bytes()
            if b"Kafka Server started" in data:
                if f"Kafka version: {VERSION}".encode() not in data:
                    raise Failure("broker_version")
                self.version = VERSION
                return
            time.sleep(.05)
        raise Failure("broker_start")

    def stop(self):
        if self.process is None:
            return True
        for signum, timeout in ((signal.SIGTERM, 3), (signal.SIGKILL, 1)):
            if not group(self.pid):
                break
            try:
                os.killpg(self.pid, signum)
            except ProcessLookupError:
                break
            try:
                self.process.wait(timeout)
            except subprocess.TimeoutExpired:
                continue
        return self.process.poll() is not None and not group(self.pid)

    @staticmethod
    def cleaned(directory):
        return Broker.cleaned(directory)

    def report(self):
        files = [p for p in (self.directory / "kafka-data").rglob("*") if p.is_file() and not p.is_symlink()]
        return dict(version=self.version, placement="same_host", pid=self.pid if self.process else None, port=self.port,
                    topic=self.topic, protocol="Kafka", security="mtls13", partition_count=1, replicas=1,
                    key="lab", batch_size=1, linger_ms=0, acknowledgments="all", auto_commit=False,
                    flush_interval_messages=1, persisted_bytes=sum(p.stat().st_size for p in files), resources=self.samples)


def run(parent, runtime, cluster):
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(1, signal.SIGTERM, 0, 0, 0) != 0 or os.getppid() != parent:
        return 1
    active = None

    def terminate(_signal, _frame):
        if active is not None:
            active.terminate()

    signal.signal(signal.SIGTERM, terminate)
    # The coordinator already retains stdout in kafka.log. Skip duplicate file appenders.
    logging = Path("broker-log4j2.properties")
    logging.write_text(BROKER_LOGGING)
    java = ["java", "-Xms64m", "-Xmx160m", "-XX:ActiveProcessorCount=2", "-XX:+UseSerialGC", "-XX:TieredStopAtLevel=1",
            "-XX:ReservedCodeCacheSize=32m", "-XX:-UsePerfData", "-Djava.io.tmpdir=.", "-Dkafka.logs.dir=logs",
            "-cp", broker_classpath(runtime)]
    setup = [*java, f"-Dlog4j2.configurationFile={runtime / 'config/tools-log4j2.yaml'}", "kafka.tools.StorageTool",
             "format", "--config", "kafka.properties", f"--cluster-id={cluster}"]
    active = subprocess.Popen(setup)
    result = active.wait()
    if result != 0 or os.getppid() != parent:
        return result or 1
    command = ["/usr/bin/prlimit", "--core=0", "--nofile=128", "--fsize=67108864", "--cpu=120", "--",
               *java, f"-Dlog4j2.configurationFile={logging.resolve()}", "kafka.Kafka", "kafka.properties"]
    # Storage initialization is done. Keep the lease PID and parent-death signal across exec.
    os.execv(command[0], command)


if __name__ == "__main__":
    sys.exit(run(int(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]))
