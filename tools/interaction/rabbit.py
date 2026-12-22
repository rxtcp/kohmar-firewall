"""Run a private RabbitMQ node and its port mapper for one benchmark attempt."""

import ctypes
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import subprocess
import sys
import time

from .broker import Broker, start_ticks
from .executor import store
from .peer import DROP_CAPS, Failure, group

LIMIT = 512
BYTES_LIMIT = 64 * 1024**2
VERSION = "4.0.5"


class RabbitBroker:
    def __init__(self, runtime, directory, topic, *, drop_caps=False):
        self.runtime = runtime
        self.directory = directory
        self.topic = topic
        self.process = None
        self.port = 0
        self.version = ""
        self.samples = []
        self.drop_caps = drop_caps
        self.password = secrets.token_hex(24)

    @property
    def pid(self):
        return self.process.pid

    def start(self, startup_s=30):
        with socket.socket() as tls, socket.socket() as epmd, socket.socket() as distribution:
            for reserve in (tls, epmd, distribution):
                reserve.bind(("127.0.0.1", 0))
            self.port = tls.getsockname()[1]
            epmd_port = epmd.getsockname()[1]
            dist_port = distribution.getsockname()[1]
        (self.directory / "rabbit-password").write_text(self.password)
        (self.directory / "rabbitmq.conf").write_text(
            f"listeners.tcp = none\nlisteners.ssl.1 = 127.0.0.1:{self.port}\n"
            "ssl_options.cacertfile = ca.pem\nssl_options.certfile = server.pem\nssl_options.keyfile = server.key\n"
            "ssl_options.verify = verify_peer\nssl_options.fail_if_no_peer_cert = true\n"
            "ssl_options.versions.1 = tlsv1.3\n"
            f"default_user = bench\ndefault_pass = {self.password}\ndefault_vhost = /kohmar\n"
            "auth_mechanisms.1 = PLAIN\nheartbeat = 10\nmax_message_size = 1048576\n"
            "log.console = true\nlog.file = false\nlog.console.level = info\n"
            "disk_free_limit.absolute = 67108864\n"
        )
        log = self.directory / "rabbit.log"
        command = [sys.executable, "-B", "-m", "interaction.rabbit", str(os.getpid()),
                   str(self.runtime), str(epmd_port), str(dist_port)]
        if self.drop_caps:
            command = [*DROP_CAPS, *command]
        env = {
            "PATH": f"{self.runtime / 'bin'}:/usr/bin:/bin", "LANG": "C.UTF-8",
            "PYTHONPATH": str(Path(__file__).resolve().parents[1]),
        }
        with log.open("wb") as stream:
            self.process = subprocess.Popen(command, cwd=self.directory, stdin=subprocess.DEVNULL,
                                            stdout=stream, stderr=subprocess.STDOUT, start_new_session=True,
                                            umask=0o077, env=env)
        store(self.directory, "broker-owner.json", {"pid": self.pid, "start_ticks": start_ticks(self.pid)})
        until = time.monotonic() + startup_s
        while time.monotonic() < until and self.process.poll() is None:
            data = log.read_bytes()
            if b"Server startup complete" in data and b"started TLS (SSL) listener" in data:
                version = re.search(rb"RabbitMQ\s+([0-9.]+)", data)
                if version is None or version[1].decode("ascii") != VERSION:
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
        data = self.directory / "rabbit-data"
        files = [path for path in data.rglob("*") if path.is_file() and not path.is_symlink()]
        return dict(version=self.version, placement="same_host", pid=self.pid if self.process else None,
                    port=self.port, topic=self.topic, protocol="AMQP 0-9-1", security="mtls13_vhost",
                    exchange="direct", virtual_host="/kohmar", queue="classic", durability=True,
                    delivery_mode=2, publisher_confirms=True, manual_consumer_ack=True, prefetch=1,
                    queue_capacity=LIMIT, queue_bytes=BYTES_LIMIT,
                    persisted_bytes=sum(path.stat().st_size for path in files), resources=self.samples)


def run(parent, runtime, epmd_port, dist_port):
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(1, signal.SIGTERM, 0, 0, 0) != 0 or os.getppid() != parent:
        return 1
    erlang = runtime / "erlang"
    epmd, = erlang.glob("erts-*/bin/epmd")
    shell = runtime / "rabbitmq/sbin/rabbitmq-server"
    env = os.environ | {
        "ERL_EPMD_ADDRESS": "127.0.0.1", "ERL_EPMD_PORT": epmd_port,
        "RABBITMQ_DIST_PORT": dist_port, "RABBITMQ_NODENAME": "kohmar@localhost",
        "RABBITMQ_CONFIG_FILE": str(Path("rabbitmq").resolve()),
        "RABBITMQ_MNESIA_BASE": str(Path("rabbit-data").resolve()),
        "RABBITMQ_PLUGINS_EXPAND_DIR": str(Path("plugins").resolve()),
        "RABBITMQ_PID_FILE": str(Path("rabbit.pid").resolve()),
        "RABBITMQ_ENABLED_PLUGINS_FILE": str(Path("enabled_plugins").resolve()),
        "RABBITMQ_LOGS": "-",
        "RABBITMQ_SERVER_ADDITIONAL_ERL_ARGS": "+S 2:2 +A 2 +SDio 1 +SDcpu 1 -home . -start_epmd false "
                                             "-kernel inet_dist_use_interface {127,0,0,1}",
    }
    Path("enabled_plugins").write_text("[].\n")
    mapper = subprocess.Popen([epmd, "-address", "127.0.0.1", "-port", epmd_port], env=env)
    server = None

    def terminate(_signal, _frame):
        if server is not None:
            server.terminate()

    signal.signal(signal.SIGTERM, terminate)
    try:
        until = time.monotonic() + 2
        while time.monotonic() < until and mapper.poll() is None:
            try:
                with socket.create_connection(("127.0.0.1", int(epmd_port)), timeout=.05):
                    break
            except OSError:
                time.sleep(.05)
        else:
            return 1
        server = subprocess.Popen(["/usr/bin/prlimit", "--core=0", "--nofile=128", "--fsize=67108864",
                                   "--cpu=120", "--", shell], env=env)
        return server.wait()
    finally:
        if mapper.poll() is None:
            mapper.terminate()
            mapper.wait()


if __name__ == "__main__":
    sys.exit(run(int(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], sys.argv[4]))
