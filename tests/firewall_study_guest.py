"""Read an isolated Firewall VM and exercise only its two synthetic UDP ports."""

import argparse
from contextlib import ExitStack, closing
import json
import os
from pathlib import Path
import select
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time

from test_netfilter_stand import GET_FIREWALL_STATE, GET_SAVED_RULES, NetfilterStandTest, write_policy_database


INTERFACE = 'ads-study0'
SENDER = 'ads-study-sender'
LOCAL = '10.82.14.2'
REMOTE = '10.82.14.1'
MODULE = Path('/sys/module/ads_netfilter')


def ip(*arguments):
    subprocess.run(['ip', *arguments], check=True, timeout=5)


def publish(path, value):
    pending = path.with_suffix('.tmp')
    pending.write_text(json.dumps(value, sort_keys=True) + '\n')
    pending.replace(path)


def network(stack):
    ip('netns', 'add', SENDER)
    stack.callback(ip, 'netns', 'delete', SENDER)
    ip('link', 'add', INTERFACE, 'type', 'veth', 'peer', 'name', 'ads-study1')
    ip('link', 'set', 'ads-study1', 'netns', SENDER)
    ip('addr', 'add', f'{LOCAL}/24', 'dev', INTERFACE)
    ip('link', 'set', INTERFACE, 'up')
    ip('-n', SENDER, 'addr', 'add', f'{REMOTE}/24', 'dev', 'ads-study1')
    ip('-n', SENDER, 'link', 'set', 'ads-study1', 'up')


def snapshot(database):
    with closing(sqlite3.connect(f'{database.as_uri()}?mode=ro', uri=True)) as db:
        persisted = [list(row) for row in db.execute('SELECT id_rule, port_dest FROM rule ORDER BY id_rule')]
    pids = []
    for name in Path('/proc').glob('[0-9]*/comm'):
        try:
            if name.read_text().strip() == 'adsd':
                pids.append(int(name.parent.name))
        except FileNotFoundError:
            continue
    result = {'at_ns': time.monotonic_ns(), 'module': MODULE.is_dir(), 'pids': pids, 'persisted': persisted}
    if result['module']:
        try:
            kernel = NetfilterStandTest()
            with kernel.policy_client() as link:
                result['flags'] = struct.unpack('=IIIII', kernel.request(link, GET_FIREWALL_STATE))
                result['rules'] = [list(row) for row in kernel.list_rules(link, GET_SAVED_RULES, counters=True)]
            result['traffic'] = {name: int(value) for name, value in
                                 (line.split() for line in Path('/proc/ads_drv').read_text().splitlines()
                                  if line.startswith('traffic_'))}
        except (OSError, AssertionError) as failure:
            result['read_error'] = type(failure).__name__
    return result


def packets(sockets, phase):
    ports = [stream.getsockname()[1] for stream in sockets]
    marker = f'firewall-stage14-{phase}-'
    injector = '''
import json
import socket
import sys
import time

marker, test_port, control_port, address = sys.argv[1:]
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
    for lane, port in enumerate((int(test_port), int(control_port))):
        for item in range(3):
            message = f'{marker}{lane}-{item}'
            at_ns = time.monotonic_ns()
            sender.sendto(message.encode(), (address, port))
            print(json.dumps([message, str(at_ns)]))
'''
    sent = subprocess.check_output(['ip', 'netns', 'exec', SENDER, sys.executable, '-c', injector,
                                    marker, *map(str, ports), LOCAL], timeout=5)
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    clock = f'vm-{boot}'
    observations = [
        {'source': 'sender', 'kind': 'sent', 'sequence': index, 'boot_id': boot,
         'clock': clock, 'message_id': message, 'at_ns': when}
        for index, (message, when) in enumerate(map(json.loads, sent.splitlines()), 1)
    ]
    received = [[] for _ in sockets]
    receiver_sequence = 0
    deadline = time.monotonic() + 0.4
    while (remaining := deadline - time.monotonic()) > 0:
        for ready in select.select(sockets, [], [], remaining)[0]:
            data, peer = ready.recvfrom(1024)
            assert peer[0] == REMOTE
            message = data.decode()
            received[sockets.index(ready)].append(message)
            receiver_sequence += 1
            observations.append({'source': 'receiver', 'kind': 'received', 'sequence': receiver_sequence,
                                 'boot_id': boot, 'clock': clock, 'message_id': message,
                                 'at_ns': str(time.monotonic_ns())})
    for lane, observed in enumerate(received):
        expected = {f'{marker}{lane}-{i}' for i in range(3)}
        assert len(observed) == len(set(observed)) and set(observed) <= expected
    return received, observations


def script(args):
    with ExitStack() as stack:
        network(stack)
        work = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='firewall-study-')))
        database = work / 'policy.sqlite'
        write_policy_database(database, 1)
        with closing(sqlite3.connect(database)) as db, db:
            db.execute('DELETE FROM rule')
        data = work / 'data/ADS'
        data.mkdir(parents=True)
        (data / 'ads.settings').write_text('flow_generate_rules=false\nflow_packs_max_count=20\n')
        (data / 'readerd.conf').write_text('buffer_delay=5\nlogging=off\n')
        (work / 'module.conf').write_text(f'path_to_ads_drv={args.module_dir}\npolicy_loader={args.bin_dir / "ADS"}\n'
                                          f'policy_database={database}\niface={INTERFACE}\ntarget=local_in\n'
                                          'sniffer=on\ndrop_packets=off\nsniffer_memory_map_size=65536\nlogging=off\n')
        ports = []
        for _ in range(2):
            udp = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            udp.bind((LOCAL, 0))
            ports.append(udp)
        publish(args.output / 'guest-initial.json', snapshot(database))
        with (args.output / 'adsd.log').open('wb') as log, subprocess.Popen(
            [sys.executable, '-I', args.launcher, 'start', '--bin-dir', args.bin_dir,
             '--lab-config-dir', work, '--device-config', args.device_config],
            env=os.environ | {'XDG_DATA_HOME': str(data.parent), 'QT_FORCE_STDERR_LOGGING': '1'},
            stdout=log, stderr=subprocess.STDOUT,
        ) as service:
            try:
                publish(args.output / 'fixture.json', {'interface': INTERFACE, 'receiver': LOCAL, 'sender': REMOTE,
                                                       'ports': [stream.getsockname()[1] for stream in ports]})
                respond(args.output, service, database, ports)
            finally:
                if service.poll() is None:
                    service.terminate()
                assert service.wait(timeout=35) == 0
                final = snapshot(database)
                publish(args.output / 'guest-cleanup.json', final)
                assert not final['module'] and not final['pids']


def respond(output, service, database, ports):
    deadline = time.monotonic() + 480
    handled = set()
    while time.monotonic() < deadline and not (output / 'stop').exists():
        assert service.poll() is None, service.returncode
        for request in sorted(output.glob('request-*.json')):
            index = request.stem.removeprefix('request-')
            if index in handled or not (index.isascii() and index.isdecimal() and len(index) <= 4):
                continue
            operation = json.loads(request.read_text())
            assert operation in ('snapshot', 'packets')
            before = snapshot(database)
            result = {'before': before}
            if operation == 'packets':
                received, observations = packets(ports, index)
                result.update(received=received, observations=observations, after=snapshot(database))
            publish(output / f'response-{index}.json', result)
            handled.add(index)
        time.sleep(0.05)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('bin-dir', 'module-dir', 'launcher', 'device-config', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    if os.geteuid() != 0 or MODULE.exists() or 'kohmar_firewall_study=1' not in Path('/proc/cmdline').read_text().split():
        raise RuntimeError('Run in an empty disposable Firewall study VM')
    script(args)


if __name__ == '__main__':
    main()
