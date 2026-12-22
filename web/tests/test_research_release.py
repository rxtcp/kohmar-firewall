"""Verify an installed research profile and restore into a second Compose project."""

import argparse
import base64
import hashlib
from http.cookiejar import CookieJar
import json
import os
from pathlib import Path
import runpy
import secrets
import socket
import ssl
import subprocess
from urllib.request import build_opener, HTTPCookieProcessor, HTTPSHandler
from uuid import uuid4

from serve_fixture import generate, PASSWORD_HASH, ROOT
from research_release_demos import demo
from test_docker import application_service, expect_http_error, experiment, open_url
from tools.lab_credentials import WEB_SECRETS


ROOT_API = '/api/experiments/interaction'
TABLES = ('device_state', 'experiment_job', 'data_import', 'interaction_study', 'interaction_plan',
          'interaction_run', 'interaction_attempt', 'interaction_file', 'interaction_origin')


def credentials(directory):
    directory.mkdir(mode=0o700)
    generate(directory, 9443)
    (directory / 'device-ca.pem').write_bytes((directory / 'ca.pem').read_bytes())
    access = directory / 'access.json'
    config = json.loads(access.read_bytes())
    config['accounts']['second'] = {'passwordHash': PASSWORD_HASH, 'devices': ['other'], 'operator': True}
    access.write_text(json.dumps(config))
    (directory / 'postgres-password').write_text(secrets.token_urlsafe(24))
    for name in WEB_SECRETS:
        (directory / name).chmod(0o444)


class Installation:
    def __init__(self, project, secret_directory, files, install):
        self.project = project
        self.files = files
        self.secrets = secret_directory
        # Pin the loopback port so the browser reconnects to the same origin after restarting the service.
        with socket.socket() as selection:
            selection.bind(('127.0.0.1', 0))
            port = selection.getsockname()[1]
        self.environment = os.environ | {
            'KOHMAR_WEB_CREDENTIALS': str(secret_directory), 'KOHMAR_RESEARCH_INSTALL': str(install),
            'KOHMAR_INTERACTION_USERS': 'fixture,second', 'KOHMAR_WEB_BIND': '127.0.0.1', 'KOHMAR_WEB_PORT': str(port),
        }

    def compose(self, *command, **kwargs):
        flags = ['--project-name', self.project]
        for file in self.files:
            flags.extend(('-f', str(file)))
        return subprocess.run(['docker', 'compose', *flags, *command], cwd=ROOT, env=self.environment,
                              check=True, text=True, **kwargs)

    def backup(self, action, archive):
        options = [option for file in self.files[1:] for option in ('--compose-file', str(file))]
        subprocess.run(['python3', 'tools/web_backup.py', action, str(archive), '--project', self.project,
                        '--credentials', str(self.secrets), *options], cwd=ROOT, env=self.environment, check=True)

    def base(self):
        return 'https://' + self.compose('port', 'web', '9443', capture_output=True).stdout.strip()

    def client(self, device=None):
        context = ssl.create_default_context(cafile=str(self.secrets / 'device-ca.pem'))
        if device:
            context.load_cert_chain(self.secrets / f'{device}.pem', self.secrets / f'{device}.key')
        return build_opener(HTTPSHandler(context=context), HTTPCookieProcessor(CookieJar()))

    def instance_versions(self):
        def result(*command):
            return self.compose('exec', '-T', *command, capture_output=True).stdout.strip()
        return {'java': result('web', 'java', '--version'),
                'postgres': result('db', 'psql', '-XAt', '-U', 'kohmar', '-c', 'show server_version'),
                'image': self.compose('images', '--format', 'json', capture_output=True).stdout.strip(),
                'kernel': result('web', 'uname', '-r')}

    def snapshot(self):
        checks = [f"SELECT '{table}',count(*) FROM {table}" for table in TABLES]
        checks.append("SELECT 'accepted', count(*) FROM interaction_attempt WHERE selected")
        query = (' UNION ALL '.join(checks) + '; '
                 "SELECT owner,id,status FROM interaction_study ORDER BY owner,id; "
                 "SELECT id,sha256 FROM interaction_file WHERE state='published' ORDER BY id; "
                 "SELECT id FROM interaction_attempt WHERE selected ORDER BY id;")
        database = self.compose('exec', '-T', 'db', 'psql', '-XAt', '-v', 'ON_ERROR_STOP=1', '-U', 'kohmar',
                                '-d', 'kohmar', '-c', query, capture_output=True).stdout.splitlines()
        files = self.compose('exec', '-T', 'web', 'python3', '-c', """
import hashlib
import json
from pathlib import Path
root = Path('/var/lib/kohmar-web')
files = {}
for file in root.rglob('*'):
    if file.is_file():
        with file.open('rb') as stream:
            files[str(file.relative_to(root))] = hashlib.file_digest(stream, 'sha256').hexdigest()
print(json.dumps(files, sort_keys=True))
""", capture_output=True).stdout
        access = {name: hashlib.sha256((self.secrets / name).read_bytes()).hexdigest() for name in WEB_SECRETS}
        return {'database': database, 'files': json.loads(files), 'credentials': access}

    def owner_checks(self, first, second):
        client = self.client()
        url = self.base()
        basic = base64.b64encode(b'second:fixture-password').decode()
        for user, owns, excluded, headers in (('fixture', first, second, {}),
                                                ('second', second, first, {'Authorization': f'Basic {basic}'})):
            session = json.loads(open_url(client, url + '/api/session', headers=headers))
            assert session['user'] == user and session['operator'] and len(session['devices']) == 1
            study = json.loads(open_url(client, url + ROOT_API + '/studies/' + owns, headers=headers))
            assert study['status'] == 'complete', study
            expect_http_error(404, client, url + ROOT_API + '/studies/' + excluded, headers=headers)


def fixture_data(installation, work):
    base = installation.base()
    frame = (ROOT / 'contracts/v1/exchange.json').read_bytes()
    receipt = json.loads(open_url(installation.client('device'), base + '/device/v1/exchange',
                                  data=frame, headers={'Content-Type': 'application/json'}))
    assert receipt['ack_sequence'] == '3'
    client = installation.client()
    session = json.loads(open_url(client, base + '/api/session'))
    capture = work / 'fixture.pcap'
    fixture = runpy.run_path(str(ROOT / 'tests/pcap_fixture.py'))
    fixture['pcap'](capture, [(fixture['START'], fixture['ethernet'](fixture['udp']()))])
    return experiment(client, base, {session['csrf_header']: session['csrf']},
                      {'mode': 'score', 'input': capture.name, 'capture': 'fixture'},
                      {capture.name: capture.read_bytes()})


def restored_data(installation, evaluation):
    base = installation.base()
    client = installation.client()
    events = json.loads(open_url(client, base + '/api/devices/lab'))['events']
    report = json.loads(open_url(client, base + f'/api/experiments/{evaluation}/report?path=score%2Frun.json'))
    assert len(events) == 3
    assert report['status'] == 'complete' and report['counts']['accepted'] == 1


def verify_data(start, recovery, work, evidence, *, full_catalog=False):
    ids = json.loads((evidence / 'browser.json').read_bytes())
    start.owner_checks(ids['id'], ids['sampleRun'])
    accepted = sum(len(ids[group]) for group in ('runs', 'controlRuns', 'repeatRuns', 'sampleRuns'))
    accepted += demo(start.client(), start.base(), evidence / 'demos', full_catalog=full_catalog)
    evaluation = fixture_data(start, work)
    restored_data(start, evaluation)
    before = start.snapshot()
    assert before['files'] and f'accepted|{accepted}' in before['database'], before['database'][:len(TABLES) + 1]
    archive = work / 'backup'
    start.backup('backup', archive)
    start.compose('down')
    recovery.backup('restore', archive)
    recovery.owner_checks(ids['id'], ids['sampleRun'])
    restored_data(recovery, evaluation)
    after = recovery.snapshot()
    with (evidence / 'restore.json').open('w') as stream:
        json.dump({'source': before, 'restored': after, 'equal': before == after}, stream, indent=2)
    assert before == after, 'PostgreSQL, volume files and access settings must survive together'


def test(args, work):
    group = 'kohmar-stage15-' + uuid4().hex[:12]
    original = work / 'original'
    restored = work / 'restored'
    credentials(original)
    fixed_image = work / 'image.yaml'
    fixed_image.write_text(json.dumps({'services': {'web': application_service(
        args.image or f'{group}:research', args.application_dir)}}))
    files = [ROOT / 'web/compose.yaml', ROOT / 'web/compose.research.yaml', fixed_image]
    if os.environ.get('KOHMAR_WEB_BUILD_CA'):
        files.append(ROOT / 'web/compose.build-ca.yaml')
    if os.environ.get('KOHMAR_WEB_GRADLE_PROPERTIES'):
        files.append(ROOT / 'web/compose.build-gradle.yaml')
    start = Installation(group, original, files, args.install)
    recovery = Installation(group + '-restore', restored, files, args.install)
    evidence = args.evidence
    try:
        if args.image:
            subprocess.run(['docker', 'image', 'inspect', args.image], check=True, stdout=subprocess.DEVNULL)
        else:
            start.compose('build', 'web')
        start.compose('up', '--detach', '--wait', '--wait-timeout', '180')
        with (evidence / 'installed.json').open('w') as stream:
            json.dump(start.instance_versions(), stream, indent=2)
        if args.probe:
            return
        container = start.compose('ps', '-q', 'web', capture_output=True).stdout.strip()
        subprocess.run(['node', 'web/tests/research_release_browser.cjs'], cwd=ROOT, check=True,
                       env=os.environ | {'KOHMAR_RELEASE_EVIDENCE': str(evidence), 'KOHMAR_RELEASE_URL': start.base(),
                                         'KOHMAR_RELEASE_TEST_CONTAINER': container})
        verify_data(start, recovery, work, evidence, full_catalog=args.full_catalog)
    finally:
        for installation in (start, recovery):
            if installation.secrets.exists() and not args.keep:
                installation.compose('down', '--volumes', '--remove-orphans')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ('install', 'evidence', 'work'):
        parser.add_argument('--' + option, required=True, type=lambda value: Path(value).resolve())
    parser.add_argument('--keep', action='store_true', help='Retain isolated containers for diagnostics')
    parser.add_argument('--probe', action='store_true', help='Check only whether the research image boots')
    parser.add_argument('--full-catalog', action='store_true', help='Verify every transport and codec in the release')
    parser.add_argument('--image', help='Use a locally loaded research image for the container checks')
    parser.add_argument('--application-dir', type=lambda value: Path(value).resolve(),
                        help='Mount a built application in the selected runtime image')
    args = parser.parse_args()
    if args.application_dir and not args.image:
        parser.error('--application-dir requires --image')
    args.evidence.mkdir(exist_ok=True, parents=True)
    args.work.mkdir(mode=0o700)
    test(args, args.work)


if __name__ == '__main__':
    main()
