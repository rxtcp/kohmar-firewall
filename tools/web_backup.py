"""Back up a Compose web installation and restore it into a fresh project."""

import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from lab_credentials import WEB_SECRETS


ROOT = Path(__file__).resolve().parents[1]
VERSION = 1


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def fileset(directory):
    names = ('postgres.dump', 'web-data.tar.gz', *(f'credentials/{name}' for name in WEB_SECRETS))
    if (directory / 'credentials').is_symlink() or any(
        (directory / name).is_symlink() or not (directory / name).is_file() for name in names
    ):
        raise RuntimeError('Backup inputs must be regular files')
    return {name: digest(directory / name) for name in names}


def compose(args, *command, credentials=None, **options):
    env = os.environ | {'KOHMAR_WEB_CREDENTIALS': str(credentials or args.credentials)}
    flags = ['--project-name', args.project, '-f', str(ROOT / 'web/compose.yaml')]
    for override in args.compose_file:
        flags.extend(('-f', str(override)))
    return subprocess.run(['docker', 'compose', *flags, *command], cwd=ROOT, env=env, check=True, **options)


def copy_credentials(source, target, private):
    target.mkdir(mode=0o700)
    for name in WEB_SECRETS:
        path = target / name
        shutil.copyfile(source / name, path)
        path.chmod(0o600 if private else 0o444)


def save_volume(args, archive):
    container = compose(args, 'ps', '-a', '-q', 'web', capture_output=True, text=True).stdout.strip()
    if not container:
        with archive.open('wb') as output:
            compose(args, 'run', '--rm', '--no-deps', '-T', '--entrypoint', 'tar', 'web',
                    '-czf', '-', '-C', '/var/lib/kohmar-web', '.', stdout=output)
        return
    with gzip.open(archive, 'wb') as output, subprocess.Popen(
        ['docker', 'cp', f'{container}:/var/lib/kohmar-web/.', '-'], stdout=subprocess.PIPE,
    ) as copy:
        shutil.copyfileobj(copy.stdout, output)
        if copy.wait():
            raise RuntimeError('Could not archive the web volume')


def backup(args):
    if not args.credentials or not args.credentials.is_dir():
        raise RuntimeError('Provide the existing credentials directory')
    if args.directory.exists() or args.directory.is_symlink():
        raise RuntimeError('Choose a new backup directory')
    running = bool(compose(args, 'ps', '-q', '--status', 'running', 'web', capture_output=True).stdout.strip())
    if running:
        compose(args, 'stop', 'web')
    try:
        with tempfile.TemporaryDirectory(prefix='.backup-', dir=args.directory.parent) as staged:
            work = Path(staged) / 'data'
            work.mkdir(mode=0o700)
            copy_credentials(args.credentials, work / 'credentials', private=True)
            with (work / 'postgres.dump').open('wb') as output:
                compose(args, 'exec', '-T', 'db', 'pg_dump', '-Fc', '-U', 'kohmar', 'kohmar', stdout=output)
            save_volume(args, work / 'web-data.tar.gz')
            (work / 'manifest.json').write_text(json.dumps({'version': VERSION, 'files': fileset(work)}, indent=2) + '\n')
            os.rename(work, args.directory)
    finally:
        if running:
            compose(args, 'up', '--detach', '--wait', 'web')


def empty_project(project):
    label = f'label=com.docker.compose.project={project}'
    for command in (('ps', '-a', '-q'), ('volume', 'ls', '-q')):
        if subprocess.run(['docker', *command, '--filter', label], check=True, capture_output=True).stdout.strip():
            return False
    return True


def restore(args):
    manifest = json.loads((args.directory / 'manifest.json').read_bytes())
    if manifest != {'version': VERSION, 'files': fileset(args.directory)}:
        raise RuntimeError('Invalid or damaged backup')
    if not args.credentials or args.credentials.exists() or args.credentials.is_symlink():
        raise RuntimeError('Choose a new directory for the restored credentials')
    if not empty_project(args.project):
        raise RuntimeError('Restore requires a new Compose project without containers or volumes')
    copy_credentials(args.directory / 'credentials', args.credentials, private=False)
    compose(args, 'up', '--detach', '--wait', '--wait-timeout', '180', 'db')
    extractor = (ROOT / 'web/packaging/restore_volume.py').read_text()
    with (args.directory / 'web-data.tar.gz').open('rb') as archive:
        compose(args, 'run', '--rm', '--no-deps', '-T', '--entrypoint', 'python3', 'web', '-c', extractor, stdin=archive)
    with (args.directory / 'postgres.dump').open('rb') as dump:
        compose(args, 'exec', '-T', 'db', 'pg_restore', '--exit-on-error', '--single-transaction',
                '--no-owner', '--no-acl', '-U', 'kohmar', '-d', 'kohmar', stdin=dump)
    compose(args, 'up', '--detach', '--wait', '--wait-timeout', '180', 'web')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('backup', 'restore'))
    parser.add_argument('directory', type=lambda value: Path(value).resolve())
    parser.add_argument('--project', required=True)
    parser.add_argument('--credentials', type=lambda value: Path(value).resolve())
    parser.add_argument('--compose-file', action='append', type=lambda value: Path(value).resolve(), default=[])
    args = parser.parse_args()
    if not re.fullmatch(r'[a-z0-9][a-z0-9_-]*', args.project):
        parser.error('Invalid Compose project name')
    if args.credentials is None and (configured := os.environ.get('KOHMAR_WEB_CREDENTIALS')):
        args.credentials = Path(configured).resolve()
    os.umask(0o077)
    if args.action == 'backup':
        backup(args)
    else:
        restore(args)
    print(f'{args.action} complete for {args.project}')


if __name__ == '__main__':
    main()
