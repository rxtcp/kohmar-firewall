"""Replay the released adapter catalog with short, independently verifiable inputs."""

import json
from pathlib import Path
import re
import subprocess
import time
from uuid import uuid4

from test_docker import expect_http_error, open_url


ROOT = Path(__file__).resolve().parents[2]
API = '/api/experiments/interaction'


def request(client, url, data=None, headers=None, timeout=30):
    return json.loads(open_url(client, url, data=data, headers=headers, timeout=timeout))


def write(path, value):
    path.write_text(json.dumps(value, indent=2) + '\n')


def variant_requests(catalog):
    for item in catalog['variants']:
        adapter = item['adapter']
        assert item['available'], item
        profile = ('mqtt-qos1' if adapter == 'T10' else
                   'controlled' if 'controlled' in item['profiles'] else item['profiles'][0])
        config = catalog['example'] | {
            'variants': [{'adapter': adapter, 'codec': item['codec'], 'profile': profile}],
            'repetitions': 1, 'timing': {'measure_s': 2, 'warmup_s': 3, 'drain_s': 4, 'cooldown_s': 0},
            'workload': catalog['example']['workload'] | {'rate_per_second': [4]},
        }
        if item['level'] == 'native':
            config['placement'] = 'in_process'
            config['workload'].update(direction='java_native', corpus='bytes')
        yield adapter, config
    for item in catalog['codecs']['formats']:
        if item['id'] in ('K01', 'K02'):
            assert item['available'], item
        if not item['available']:
            continue
        yield item['id'], catalog['codecs']['example'] | {
            'variants': [{'adapter': item['id'], 'codec': item['codec'], 'profile': 'materialized-v1'}],
            'repetitions': 1,
        }


def launch(client, root, headers, config, directory, source=None):
    if directory.exists():
        archived = json.loads((directory / 'verified.json').read_bytes())
        assert archived['valid'] and archived['accepted_runs'] == 1, archived
        url = f"{root}/studies/{archived['study_id']}"
        assert request(client, url, headers=headers)['status'] == 'complete'
        runs = request(client, url + '/runs', headers=headers)
        assert runs == json.loads((directory / 'runs.json').read_bytes())
        selected, = (attempt['metrics'] for run in runs for attempt in run['attempts'] if attempt['selected'])
        return archived['study_id'], selected
    directory.mkdir()
    body = json.dumps(config).encode()
    post = headers | {'Content-Type': 'application/json'}
    preview = request(client, root + '/preview', body, post)
    assert preview['available'] and preview['runs'] == 1, preview
    route = '/studies' if source is None else '/studies/' + source + '/reproduce'
    draft = request(client, root + route, body, post | {'Idempotency-Key': str(uuid4()),
                                                        'X-Study-Fingerprint': preview['fingerprint']})
    url = f"{root}/studies/{draft['id']}"
    start = headers | {'Idempotency-Key': str(uuid4()), 'If-Match': str(draft['version']),
                       'X-Plan-SHA256': preview['plan_sha256']}
    if source is None:
        rejected = start | {'Idempotency-Key': str(uuid4()), 'If-Match': str(draft['version'] + 1)}
        expect_http_error(409, client, url + '/start', data=b'', headers=rejected)
        assert request(client, url, headers=headers)['status'] == 'draft'
        write(directory / 'refusal.json', {'status': 409, 'field': 'version', 'remaining_state': 'draft'})
    request(client, url + '/start', b'', start)
    deadline = time.monotonic() + 150
    while True:
        card = request(client, url, headers=headers)
        if card['status'] in {'complete', 'failed', 'cancelled', 'interrupted'} or time.monotonic() >= deadline:
            break
        time.sleep(1)
    write(directory / 'card.json', card)
    runs = request(client, url + '/runs', headers=headers)
    write(directory / 'runs.json', runs)
    for run in runs:
        for attempt in run['attempts']:
            for entry in attempt['files']:
                assert re.fullmatch(r'[A-Za-z0-9._/-]+', entry['name']) and '..' not in entry['name'].split('/')
                target = directory / attempt['id'] / entry['name']
                target.parent.mkdir(exist_ok=True, parents=True)
                target.write_bytes(open_url(client, url + '/artifacts/' + entry['id'], headers=headers))
    assert card['status'] == 'complete', card
    selected, = (attempt['metrics'] for run in runs for attempt in run['attempts'] if attempt['selected'])
    package = directory / 'study.zip'
    package.write_bytes(open_url(client, url + '/archive', headers=headers, timeout=120))
    with (directory / 'verified.json').open('w') as stream:
        subprocess.run(['python3', 'tools/check_study_archive.py', package], cwd=ROOT, check=True, stdout=stream)
    return draft['id'], selected


def demo(client, base, evidence, *, full_catalog=False):
    evidence.mkdir(exist_ok=True)
    session = request(client, base + '/api/session')
    headers = {session['csrf_header']: session['csrf']}
    root = base + API
    catalog = request(client, root + '/capabilities', timeout=150)
    write(evidence / 'capabilities.json', catalog)
    if full_catalog:
        assert [item['adapter'] for item in catalog['variants']] == [f'T{index:02}' for index in range(1, 23)]
        assert [item['id'] for item in catalog['codecs']['formats']] == [f'K{index:02}' for index in range(1, 8)]
        assert all(item['available'] for item in catalog['variants'] + catalog['codecs']['formats']), catalog
    outcome = {}
    for adapter, config in variant_requests(catalog):
        test = evidence / adapter
        input_file = test / 'request.json'
        test.mkdir(exist_ok=True)
        if input_file.exists():
            assert json.loads(input_file.read_bytes()) == config, adapter
        else:
            write(input_file, config)
        original, first = launch(client, root, headers, config, test / 'original')
        outcome[adapter] = {'source': original}
        samples = [first['report']]
        if not full_catalog:
            replay, second = launch(client, root, headers, config, test / 'replay', original)
            assert first['inputs_sha256'] == second['inputs_sha256'], adapter
            samples.append(second['report'])
            outcome[adapter]['replay'] = replay
        if adapter.startswith('K'):
            operations = {'loop', 'encode', 'encode_reuse', 'decode'}
            if adapter in {'K05', 'K06'}:
                operations.update({'validate', 'read_fields'})
            for result in samples:
                measured = [(entry['language'], entry['operation']) for entry in result['operations']]
                assert len(measured) == 2 * len(operations)
                assert set(measured) == {(language, operation) for language in ('cpp', 'java') for operation in operations}
        else:
            native = first['level'] == 'native'
            counts = ('planned', 'acknowledged', 'errors') if native else (
                'planned', 'acknowledged', 'delivered', 'duplicates')
            for result in samples:
                assert result['valid'] and result['planned'] == result['acknowledged'], result
                if native:
                    assert result['ackLevel'] == 'local' and result['errors'] == '0', result
                else:
                    assert result['delivered'] == result['planned'] and result['duplicates'] == '0', result
            for result in samples[1:]:
                assert all(samples[0][key] == result[key] for key in counts), adapter
        write(evidence / 'outcome.json', outcome)
    assert {*(f'T{index:02}' for index in range(1, 11)), 'K01', 'K02'} <= set(outcome)
    return sum(len(ids) for ids in outcome.values())
