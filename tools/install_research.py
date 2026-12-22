"""Install the Linux research agents into a new, relocatable operator directory."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tempfile
from zipfile import ZipFile

from interaction import passport


CORE_PROGRAMS = ('benchmark_agent', 'benchmark_codec')
OPTIONAL_PROGRAMS = ('benchmark_agent_pb', 'benchmark_agent_grpc', 'benchmark_agent_mqtt', 'benchmark_agent_zmq', 'benchmark_agent_quic', 'benchmark_agent_rabbit', 'benchmark_agent_kafka', 'benchmark_agent_nats',
                     'benchmark_codec_pb', 'benchmark_codec_msgpack', 'benchmark_codec_cbor', 'benchmark_codec_flatbuffers',
                     'benchmark_codec_capnp', 'benchmark_codec_binary')
OPTIONAL_LIBRARIES = ('libbenchmark_ipc_ring.so', 'libbenchmark_native.so', 'libkohmar_quic.so')
SYSTEM = {'libc.so.6', 'libm.so.6', 'libpthread.so.0', 'libdl.so.2', 'librt.so.1', 'libresolv.so.2'}
JAVA_NATIVE_ARCH = {'x86_64': ('x86-64', 'x86_64'), 'aarch64': ('aarch64', 'aarch_64')}


def executable(source, target, tool, rpath):
    shutil.copy2(source, target, follow_symlinks=True)
    set_rpath(target, tool, rpath)


def set_rpath(target, tool, rpath):
    subprocess.run([tool, '--force-rpath', '--set-rpath', rpath, target], check=True, timeout=20)


def dependencies(source, destination):
    response = subprocess.run(['ldd', source], check=True, timeout=20, text=True, capture_output=True)
    if '=> not found' in response.stdout:
        raise RuntimeError(f'Missing runtime library for {source.name}')
    for name, path in re.findall(r'(?m)^\s*(\S+) => (\S+) \(', response.stdout):
        if name in SYSTEM:
            continue
        target = destination / name
        if not target.is_file():
            shutil.copyfile(path, target)
        if passport.digest(target) != passport.digest(Path(path)):
            raise RuntimeError(f'Inconsistent runtime versions of {name}')


def copy_sources(root):
    names = passport.command('git', 'ls-files', '-z', '--cached').split('\0')
    files = sorted(name for name in names if name and (passport.ROOT / name).is_file()
                   and not (passport.ROOT / name).is_symlink())
    for name in files:
        source = passport.ROOT / name
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
    return files


def java_assets(root, libraries):
    jar = root / 'web/server/build/libs'
    jar.mkdir(parents=True, exist_ok=True)
    shutil.copy2(libraries / 'benchmark-agent.jar', jar)
    kafka = libraries / 'benchmark-agent-kafka.jar'
    if kafka.is_file() and (libraries / 'agent-libs/kafka-clients-4.2.0.jar').is_file():
        shutil.copy2(kafka, jar)
    dependencies = jar / 'agent-libs'
    shutil.copytree(libraries / 'agent-libs', dependencies)
    architecture = JAVA_NATIVE_ARCH.get(platform.machine())
    if architecture is None:
        return
    jna, netty = architecture
    # Keep the pinned libraries on the read-only installation mount so that /tmp can stay noexec.
    native = dependencies / 'native'
    for pattern, entry in (
            ('jna-*.jar', f'com/sun/jna/linux-{jna}/libjnidispatch.so'),
            ('grpc-netty-shaded-*.jar', f'META-INF/native/libio_grpc_netty_shaded_netty_transport_native_epoll_{netty}.so')):
        for dependency in sorted(dependencies.glob(pattern)):
            with ZipFile(dependency) as archive:
                if entry in archive.namelist():
                    native.mkdir(exist_ok=True)
                    (native / Path(entry).name).write_bytes(archive.read(entry))


def rabbit_assets(source, agents, patchelf):
    broker = agents / 'rabbit-runtime'
    shutil.copytree(source, broker, symlinks=True)
    runtime = agents / 'runtime'
    if not (runtime / 'libcrypto.so.3').is_file():
        return
    # Erlang dlopens its crypto NIFs. Their lookup must resolve the packaged OpenSSL too.
    for library in sorted(broker.glob('erlang/lib/crypto-*/priv/lib/*.so')):
        needed = subprocess.check_output([patchelf, '--print-needed', library], timeout=20, text=True).splitlines()
        if 'libcrypto.so.3' in needed:
            set_rpath(library, patchelf, '$ORIGIN/' + os.path.relpath(runtime, library.parent))


def install(args, root):
    names = copy_sources(root)
    (root / 'release.json').write_text(json.dumps({'version': 1, 'source_files': names,
        'source_sha256': passport.source_digest(names, strict=True), 'revision': passport.command('git', 'rev-parse', 'HEAD'),
        'dirty': bool(passport.command('git', 'status', '--porcelain'))}, indent=2) + '\n')
    java_assets(root, args.java_libraries)
    agents = root / 'agents'
    agents.mkdir()
    runtime = agents / 'runtime'
    runtime.mkdir()
    records = {}
    programs = [args.build / name for name in CORE_PROGRAMS]
    programs.extend(args.build / name for name in OPTIONAL_PROGRAMS if (args.build / name).is_file())
    for source in programs:
        target = agents / source.name
        dependencies(source, runtime)
        executable(source, target, args.patchelf, '$ORIGIN/runtime')
        records[source.name] = {'sha256': passport.digest(target), 'build': passport.build(source)}
    for name in OPTIONAL_LIBRARIES:
        source = args.build / name
        if source.is_file():
            dependencies(source, runtime)
            executable(source, agents / name, args.patchelf, '$ORIGIN/runtime')
    if args.rabbit_runtime:
        rabbit_assets(args.rabbit_runtime, agents, args.patchelf)
    if args.kafka_runtime:
        shutil.copytree(args.kafka_runtime, agents / 'kafka-runtime', symlinks=True)
    if args.nats_runtime:
        shutil.copytree(args.nats_runtime, agents / 'nats-runtime', symlinks=True)
    if args.broker:
        dependencies(args.broker, runtime)
        broker = agents / 'mqtt-broker'
        executable(args.broker, broker, args.patchelf, '$ORIGIN/runtime')
        probe = subprocess.run([broker, '-h'], capture_output=True, text=True, timeout=5)
        version = re.search(r'(?m)^mosquitto version [0-9.]+$', probe.stdout + probe.stderr)
        if not version or probe.returncode not in (0, 3):
            raise RuntimeError('Cannot identify the installed Mosquitto binary')
        (agents / 'mqtt-version.txt').write_text(version.group() + '\n')
    plugin = args.qt_plugins / 'tls/libqopensslbackend.so'
    destination = runtime / 'plugins/tls'
    destination.mkdir(parents=True)
    dependencies(plugin, runtime)
    executable(plugin, destination / plugin.name, args.patchelf, '$ORIGIN/../..')
    # A library's own RUNPATH overrides the executable's inherited RPATH.
    # Resolve its dependencies from the same directory as the copied library.
    for library in sorted(runtime.iterdir()):
        if library.is_file() and subprocess.check_output([args.patchelf, '--print-rpath', library], timeout=20).strip():
            set_rpath(library, args.patchelf, '$ORIGIN')
    (agents / 'qt.conf').write_text('[Paths]\nPlugins=runtime/plugins\n')
    (agents / 'builds.json').write_text(json.dumps(records, indent=2) + '\n')
    with (root / 'SHA256SUMS').open('w') as stream:
        for path in sorted(root.rglob('*')):
            if path.is_file() and path.name != 'SHA256SUMS':
                print(passport.digest(path), path.relative_to(root).as_posix(), sep='  ', file=stream)
    copied = hashlib.sha256()
    for name in names:
        copied.update(name.encode() + b'\0' + passport.digest(root / name).encode() + b'\n')
    expected = json.loads((root / 'release.json').read_bytes())['source_sha256']
    if copied.hexdigest() != expected:
        raise RuntimeError('Source inventory changed while installing')
    for path in [root, *root.rglob('*')]:
        path.chmod(0o755 if path.is_dir() or path.stat().st_mode & 0o111 else 0o644)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('build', 'java-libraries', 'qt-plugins', 'destination'):
        parser.add_argument('--' + name, type=lambda value: Path(value).resolve(), required=True)
    parser.add_argument('--rabbit-runtime', type=lambda value: Path(value).resolve())
    parser.add_argument('--nats-runtime', type=lambda value: Path(value).resolve())
    parser.add_argument('--kafka-runtime', type=lambda value: Path(value).resolve())
    parser.add_argument('--broker', type=lambda value: Path(value).resolve())
    parser.add_argument('--patchelf', default='patchelf')
    args = parser.parse_args()
    if args.destination.exists() or args.destination.is_symlink():
        parser.error('Choose a new installation directory')
    with tempfile.TemporaryDirectory(prefix='.research-', dir=args.destination.parent) as staged:
        root = Path(staged) / 'release'
        root.mkdir()
        install(args, root)
        os.rename(root, args.destination)
    print(f'Installed research agents in {args.destination}')


if __name__ == '__main__':
    main()
