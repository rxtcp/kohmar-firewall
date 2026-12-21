"""Forward one disposable guest connection to the loopback test server."""

import argparse
import os
from pathlib import Path
import socket
import sys
from threading import Thread
import time


def forward(client, peer, disconnected):
    try:
        while (data := os.read(client, 65536)) and not disconnected.is_file():
            peer.sendall(data)
        peer.shutdown(socket.SHUT_WR)
    except OSError:
        return


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('port', type=int)
    parser.add_argument('disconnect', type=Path)
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535:
        parser.error('Use an unprivileged loopback listener')
    if args.disconnect.is_file():
        return
    with socket.create_connection(('127.0.0.1', args.port), timeout=5) as service:
        service.settimeout(0.2)
        Thread(target=forward, args=(sys.stdin.fileno(), service, args.disconnect), daemon=True).start()
        deadline = time.monotonic() + 20
        while not args.disconnect.is_file() and time.monotonic() < deadline:
            try:
                data = service.recv(65536)
            except TimeoutError:
                continue
            if not data:
                break
            sys.stdout.buffer.write(data)
            sys.stdout.buffer.flush()
            deadline = time.monotonic() + 20


if __name__ == '__main__':
    main()
