"""Lease a loopback NATS server with optional file-backed JetStream."""

import ctypes
import os
import signal
import socket
import subprocess
import sys
import time

from .broker import Broker, start_ticks
from .executor import store
from .peer import DROP_CAPS, Failure

VERSION = '2.10.27'


class NatsBroker(Broker):
    def __init__(self, executable, directory, topic, jetstream, *, drop_caps=False):
        super().__init__(executable, directory, topic, drop_caps=drop_caps)
        self.jetstream = jetstream

    def start(self, startup_s=30):
        with socket.socket() as reserve:
            reserve.bind(('127.0.0.1', 0))
            self.port = reserve.getsockname()[1]
        config = (
            f'listen: "127.0.0.1:{self.port}"\nmax_payload: 1052672\nmax_connections: 16\nmax_pending: 67108864\n'
            'tls { cert_file: "server.pem", key_file: "server.key", ca_file: "ca.pem", verify: true, '
            'min_version: "1.3", handshake_first: true, timeout: 4 }\n'
        )
        if self.jetstream:
            config += 'jetstream { store_dir: "jetstream", max_mem_store: 16777216, max_file_store: 134217728 }\n'
        (self.directory / 'broker.conf').write_text(config)
        log = self.directory / 'nats.log'
        command = [sys.executable, '-B', '-m', 'interaction.nats', str(os.getpid()), str(self.executable)]
        if self.drop_caps:
            command = [*DROP_CAPS, *command]
        env = {'PATH': '/usr/bin:/bin', 'LANG': 'C', 'GOMAXPROCS': '2', 'GOMEMLIMIT': '96MiB',
               'PYTHONPATH': os.path.dirname(os.path.dirname(__file__))}
        with log.open('wb') as stream:
            self.process = subprocess.Popen(command, cwd=self.directory, stdin=subprocess.DEVNULL, stdout=stream,
                                            stderr=subprocess.STDOUT, start_new_session=True, umask=0o077, env=env)
        store(self.directory, 'broker-owner.json', {'pid': self.pid, 'start_ticks': start_ticks(self.pid)})
        until = time.monotonic() + startup_s
        while time.monotonic() < until and self.process.poll() is None:
            data = log.read_bytes()
            if b'Server is ready' in data:
                if f'Version:  {VERSION}'.encode() not in data:
                    raise Failure('broker_version')
                self.version = VERSION
                return
            time.sleep(.025)
        raise Failure('broker_start')

    def report(self):
        data = self.directory / 'jetstream'
        return dict(version=self.version, placement='same_host', pid=self.pid if self.process else None, port=self.port,
                    topic=self.topic, protocol='NATS', security='mtls13', persistence=self.jetstream,
                    publisher_ack=self.jetstream, manual_ack=self.jetstream, max_in_flight=1,
                    queue_capacity=512, queue_bytes=67108864,
                    persisted_bytes=sum(p.stat().st_size for p in data.rglob('*') if p.is_file()), resources=self.samples)


if __name__ == '__main__':
    parent, executable = int(sys.argv[1]), sys.argv[2]
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(1, signal.SIGTERM, 0, 0, 0) != 0 or os.getppid() != parent:
        sys.exit(1)
    os.execv('/usr/bin/prlimit', ['/usr/bin/prlimit', '--core=0', '--nofile=64', '--fsize=67108864',
                                 '--cpu=120', '--', executable, '-c', 'broker.conf'])
