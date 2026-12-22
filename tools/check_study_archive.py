"""Verify a portable v1 study and recompute accepted reports with the repository's Python verifiers."""

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import sqlite3
import stat
import struct
import tempfile
import zipfile

import check_codecs
from check_interaction import verify as verify_value
import check_native
import check_transport

MAX_ARCHIVE = 512 << 20
MAX_ENTRY = 64 << 20
MAX_EXPANDED = 1 << 30
MAX_FILES = 60000
MAX_CHECKSUMS = (MAX_FILES - 1) * (256 + 67)
REQUIRED = {
    'manifest.json', 'plan/request.json', 'plan/resolved.json', 'plan/schedule.jsonl', 'inputs/index.json',
    'environment/cpp.json', 'environment/java.json', 'analysis/method.json', 'analysis/summary.json',
    'analysis/summary.csv', 'report.pdf', 'README.md',
}
ORIGINAL = {
    'result.json', 'events.json', 'before.json', 'after.json', 'plan.json', 'report.json', 'summary.json',
    'schema.json', 'sender.json', 'source.json', 'fault.json', 'network.json', 'broker.json', 'handler.jsonl',
    'polls.jsonl', 'polls.jsonl.gz', 'handler.jsonl.gz', 'messages.proto', 'messages.fbs', 'messages.capnp', 'transport.proto', 'service.proto', 'unary.proto',
    'binary-v1.json', 'cpp/frame.bin', 'java/frame.bin',
}
UUID = re.compile(r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}')
BLOCK = re.compile(r'(?:cpp|java)/(?:index\.json|block-[0-9]+\.jsonl)|resource-(?:index\.json|[0-9]+\.jsonl)')


class InvalidArchive(ValueError):
    def __init__(self, field, reason):
        super().__init__(f'{field}: {reason}')
        self.field = field
        self.reason = reason


def require(condition, field, reason):
    if not condition:
        raise InvalidArchive(field, reason)


def safe_name(name):
    parts = name.split('/')
    require(len(name) <= 256 and len(parts) <= 9 and re.fullmatch(r'[A-Za-z0-9._/-]+', name)
            and all(part not in ('', '.', '..') and len(part) <= 80 for part in parts), 'path', name)
    return name


def entries_before_open(path):
    size = path.stat().st_size
    require(22 <= size <= MAX_ARCHIVE, 'archive', 'compressed size')
    with path.open('rb') as stream:
        stream.seek(max(0, size - 65557))
        tail = stream.read(65557)
    position = len(tail) - 22
    while position >= 0:
        position = tail.rfind(b'PK\x05\x06', 0, position + 4)
        if position < 0:
            break
        if position + 22 <= len(tail):
            disk, start, on_disk, count, length, offset, comment = struct.unpack_from('<HHHHIIH', tail, position + 4)
            if position + 22 + comment == len(tail):
                require(disk == start == 0 and 1 <= count <= MAX_FILES and count == on_disk
                        and offset + length == size - len(tail) + position, 'archive', 'central directory')
                return count
        # Search strictly before the next possible end record.
        position -= 4
    raise InvalidArchive('archive', 'end of central directory')


def unpack(path, root):
    count = entries_before_open(path)
    actual = {}
    total = 0
    with zipfile.ZipFile(path) as archive:
        require(len(archive.infolist()) == count, 'archive', 'entry count')
        for info in archive.infolist():
            name = safe_name(info.filename)
            require(name not in actual and not info.is_dir() and not stat.S_ISLNK(info.external_attr >> 16)
                    and info.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED) and not info.flag_bits & 1,
                    'entry', name)
            total += info.file_size
            require(0 <= info.file_size <= MAX_ENTRY and total <= MAX_EXPANDED
                    and (name != 'checksums.sha256' or info.file_size <= MAX_CHECKSUMS), 'quota', name)
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            checksum = hashlib.sha256()
            size = 0
            with archive.open(info) as source, path.open('xb') as target:
                while block := source.read(65536):
                    size += len(block)
                    require(size <= info.file_size, 'size', name)
                    checksum.update(block)
                    target.write(block)
            require(size == info.file_size, 'size', name)
            actual[name] = checksum.hexdigest()
    require(actual.pop('checksums.sha256', None) is not None, 'checksums', 'missing index')
    declared = {}
    with (root / 'checksums.sha256').open(encoding='utf-8') as stream:
        for line in stream:
            checksum, separator, name = line.rstrip('\n').partition('  ')
            require(separator and re.fullmatch(r'[0-9a-f]{64}', checksum) and name not in declared
                    and len(declared) < MAX_FILES - 1, 'checksums', 'invalid index row')
            declared[safe_name(name)] = checksum
    require(actual == declared and REQUIRED <= actual.keys(), 'checksums', 'entry set or digest differs')
    return actual


def read(path):
    require(path.stat().st_size <= 16 << 20, 'document', path.name)
    with path.open(encoding='utf-8') as stream:
        return json.load(stream)


def indexed_rows(directory, role):
    index = read(directory / role / 'index.json')
    require(int(index['missing']) == 0 and len(index['blocks']) <= MAX_FILES, 'observations', 'incomplete index')
    for i, block in enumerate(index['blocks']):
        name = f'block-{i}.jsonl'
        file = directory / role / name
        require(block['name'] == name and file.stat().st_size == block['bytes'], 'observations', name)
        count = 0
        checksum = hashlib.sha256()
        with file.open('rb') as stream:
            for line in stream:
                require(len(line) <= 1000000, 'observations', 'row too large')
                checksum.update(line)
                count += 1
                yield json.loads(line)
        require(count == block['rows'] and checksum.hexdigest() == block['sha256'], 'observations', name)


def large_transport(directory, expected):
    """Use disk-backed grouping and ranking when a transport journal contains many rows."""
    plan = read(directory / 'plan.json')
    manifest = plan['manifest']
    run = manifest['runs'][plan['repeat']]
    result = read(directory / 'result.json')
    require(result['clean'] and result['status'] == 'complete' and result['attempt_id'] == run['attempt_id'], 'status', 'result')
    reverse = manifest['request']['workload']['direction'] == 'java_to_cpp'
    sender, receiver = ('java', 'cpp') if reverse else ('cpp', 'java')
    timing = manifest['request']['timing']
    workload = manifest['request']['workload']
    devices, = workload['devices']
    rate, = workload['rate_per_second']
    if workload.get('rate_basis') == 'per_device':
        rate *= devices
    size, = workload['payload_bytes']
    scenario = manifest['request'].get('scenario', {}).get('id')
    seed = int(workload['seed'])
    count = rate * timing['measure_s']
    deadline = (timing['measure_s'] + timing['drain_s']) * 10**9

    def identity(row):
        require(row['study_id'] == manifest['study_id'] and row['attempt_id'] == run['attempt_id']
                and row['run_id'] == run['run_id'] and row['variant_id'] == run['variant_id']
                and row['phase'] == 'measure' and row['correlation_id'] == row['source_id'] + '-' + row['sequence'],
                'observations', 'identity')
        ordinal = check_transport.global_ordinal(row['source_id'], row['sequence'], devices)
        require(ordinal <= count and row['payload_bytes'] == size, 'observations', 'planned ordinal or size')
        return ordinal

    def sends():
        for row in indexed_rows(directory, sender):
            require(row['role'] == 'sender' and int(row['deadline_ns']) == deadline, 'observations', 'sender')
            ordinal = identity(row)
            require(int(row['scheduled_ns']) == check_transport.REFERENCE['scheduled_ns'](
                ordinal - 1, count, rate, scenario, seed=seed, repeat=plan['repeat']), 'observations', 'schedule')
            ack = row.get('ack_received_ns')
            if ack is not None:
                require(row['content_verified'] and row['ack_level'] == 'handler'
                        and int(row['submitted_ns']) <= int(ack) <= deadline, 'observations', 'confirmation')
            require('submitted_ns' in row or row['outcome'] == 'rejected' and ack is None, 'observations', 'unsent')
            yield (ordinal, row['send_index'], row.get('submitted_ns'), ack, row['scheduled_ns'], row['outcome'],
                   row.get('encoded_bytes'), row.get('framed_bytes'), row.get('batch_id'))

    def receives():
        for row in indexed_rows(directory, receiver):
            require(row['role'] == 'receiver' and row['content_verified'], 'observations', 'receiver')
            if row['phase'] == 'warmup':
                require(timing['warmup_s'] > 0 and row['ack_level'] == 'handler', 'observations', 'warmup')
                identity(row | {'phase': 'measure'})
                continue
            elapsed = int(row['handled_ns']) - int(row['received_ns'])
            require(elapsed >= 0, 'observations', 'processing time')
            yield (identity(row), row['send_index'], elapsed, int(row['out_of_order']), int(row['duplicate']))

    with sqlite3.connect(directory / 'verification.sqlite') as database:
        database.executescript("""
            PRAGMA temp_store=FILE;
            CREATE TABLE sender (id INT, seq INT, submitted INT, ack INT, due INT, outcome TEXT,
                encoded INT, framed INT, batch TEXT, PRIMARY KEY (id, seq)) WITHOUT ROWID;
            CREATE TABLE receiver (id INT, seq INT, handling INT, reordered INT, duplicate INT);
            CREATE INDEX receipt ON receiver(id, seq);
        """)
        database.executemany('INSERT INTO sender VALUES(?,?,?,?,?,?,?,?,?)', sends())
        database.executemany('INSERT INTO receiver VALUES(?,?,?,?,?)', receives())
        return disk_metrics(database, expected, timing['measure_s'], count, size)


def disk_metrics(database, expected, seconds, count, size):
    require(database.execute("""
        SELECT count(*) FROM receiver r WHERE NOT EXISTS
            (SELECT 1 FROM sender s WHERE s.id=r.id AND s.seq=r.seq AND s.submitted IS NOT NULL)
    """).fetchone()[0] == 0, 'observations', 'unmatched receipt')
    require(database.execute("""
        SELECT count(*) FROM sender s WHERE (s.submitted < s.due) OR (s.seq > 0 AND NOT EXISTS
          (SELECT 1 FROM sender prior WHERE prior.id=s.id AND prior.seq=s.seq-1 AND prior.submitted IS NOT NULL))
    """).fetchone()[0] == 0, 'observations', 'transmission order')
    database.executescript("""
        CREATE TEMP TABLE operations AS SELECT id, min(due) AS due, min(submitted) AS submitted,
          min(ack) AS ack, max(outcome='timeout') AS timeout,
          (SELECT outcome FROM sender first WHERE first.id=s.id AND first.ack IS NOT NULL
           ORDER BY first.ack LIMIT 1) AS confirmed_outcome
        FROM sender s GROUP BY id;
        CREATE TEMP TABLE handled AS SELECT id, min(rowid) AS first FROM receiver GROUP BY id;
    """)
    require(database.execute("""
        SELECT count(*) FROM receiver r JOIN handled h USING(id) WHERE r.duplicate <> (r.rowid <> h.first)
    """).fetchone()[0] == 0, 'observations', 'repeated handling flags')
    require(database.execute("""
        SELECT count(*) FROM operations o WHERE o.ack IS NOT NULL AND NOT EXISTS
            (SELECT 1 FROM handled h WHERE h.id=o.id)
    """).fetchone()[0] == 0, 'observations', 'confirmation without receipt')
    window = seconds * 10**9
    p, submitted, ack, drains, first, timeouts, rejects = database.execute("""
        SELECT count(*), count(submitted), count(ack), coalesce(sum(ack>=?),0), coalesce(sum(submitted<?),0),
          coalesce(sum(timeout),0), coalesce(sum(confirmed_outcome='rejected'),0) FROM operations
    """, (window, window)).fetchone()
    delivered = database.execute('SELECT count(*) FROM handled').fetchone()[0]
    received, reordered = database.execute('SELECT count(*), coalesce(sum(reordered),0) FROM receiver').fetchone()
    require(ack <= delivered <= submitted <= p == count, 'report', 'event balance')
    transmissions, volumes, encoded, frames = database.execute("""
        SELECT count(*), count(encoded), coalesce(sum(encoded),0), count(framed) FROM sender WHERE submitted IS NOT NULL
    """).fetchone()
    framed = None
    if frames == transmissions and transmissions:
        frames_are_consistent = database.execute("""
            SELECT count(*) FROM (SELECT batch FROM sender WHERE batch IS NOT NULL AND submitted IS NOT NULL
                GROUP BY batch HAVING min(framed)<>max(framed))
        """).fetchone()[0] == 0
        require(frames_are_consistent, 'observations', 'batch bytes')
        framed = database.execute("""
            SELECT sum(framed) FROM (SELECT max(framed) AS framed FROM sender WHERE submitted IS NOT NULL
                GROUP BY coalesce(batch, 'unbatched:'||id||':'||seq))
        """).fetchone()[0]
    errors = p - ack + rejects
    lost = submitted - delivered
    useful = ack - drains
    metrics = dict(planned=p, submitted=submitted, delivered=delivered, acknowledged=ack, timeouts=timeouts,
                   unsent=p-submitted, unconfirmed=delivered-ack, notDelivered=lost, duplicates=received-delivered,
                   errors=errors, unmatched=lost, late=0, conflicts=0, missing=0, brokerAcks=0, reordered=reordered,
                   transmissions=transmissions, duringDrain=drains, payloadBytes=size*transmissions)
    report = {key: str(value) for key, value in metrics.items()}
    loss = 100 * lost / submitted if submitted else None
    report.update(valid=True, ackLevel='handler', encodedBytes=str(encoded) if volumes == transmissions and transmissions else None,
                  framedBytes=str(framed) if framed is not None else None, lossReason=None if submitted else 'no_submissions',
                  unmatchedPercent=loss, lossPercent=loss, errorPercent=100 * errors / p if p else None,
                  timeoutPercent=100 * timeouts / p if p else None, plannedRate=p / seconds, submittedRate=first / seconds,
                  usefulRate=useful / seconds, plannedBytesPerSecond=p * size / seconds,
                  submittedBytesPerSecond=first * size / seconds, usefulBytesPerSecond=useful * size / seconds,
                  drainFraction=drains / ack if ack else None, oneWay=check_transport.distribution([]),
                  oneWayReason='incompatible_clocks' if delivered else 'no_pairs')
    sources = {
        'rtt': "SELECT ack-submitted AS value FROM operations WHERE confirmed_outcome='ok'",
        'scheduledRtt': "SELECT ack-due AS value FROM operations WHERE confirmed_outcome='ok'",
        'generatorLag': 'SELECT submitted-due AS value FROM operations WHERE submitted IS NOT NULL',
        'processing': 'SELECT r.handling AS value FROM receiver r JOIN handled h ON h.first=r.rowid',
    }
    for key, query in sources.items():
        report[key] = disk_distribution(database, query)
    verify_value(report, expected, 'report')
    return 'streaming_report'


def disk_distribution(database, query):
    count = database.execute(f'SELECT count(*) FROM ({query})').fetchone()[0]
    if not count:
        return check_transport.distribution([])
    quantiles = dict(min=1, p25=250, p50=500, p75=750, p95=950, p99=990, p999=999, max=1000)
    ranks = {key: (count * numerator + 999) // 1000 for key, numerator in quantiles.items()}
    ranks['min'] = 1
    picked = {}
    mean = variance = 0.0
    for ordinal, (value,) in enumerate(database.execute(f'{query} ORDER BY value'), 1):
        delta = value - mean
        mean += delta / ordinal
        variance += delta * (value - mean)
        for key, rank in ranks.items():
            if ordinal == rank:
                picked[key] = value
    iqr = picked.pop('p75') - picked.pop('p25')
    tails = {key: (1000 - quantiles[key]) * count // 1000 for key in ('p50', 'p95', 'p99', 'p999')}
    return dict(count=count, mean=mean, sampleSd=math.sqrt(max(0.0, variance) / (count - 1)) if count > 1 else None,
                iqr=str(iqr), tailCounts=tails, smallTail=[key for key, value in tails.items() if value < 10],
                **{key: str(value) for key, value in picked.items()})


def verify(path):
    with tempfile.TemporaryDirectory(prefix='kohmar-archive-') as scratch:
        root = Path(scratch) / 'archive'
        root.mkdir()
        files = unpack(path, root)
        manifest = read(root / 'manifest.json')
        require(manifest['archive_version'] == manifest['metrics_version'] == 1, 'manifest', 'unknown version')
        original = manifest['provenance']['study_id']
        require(UUID.fullmatch(original), 'manifest', 'study identifier')
        request = read(root / 'plan/request.json')
        resolved = read(root / 'plan/resolved.json')
        require(resolved['request'] == request and manifest['provenance']['plan_sha256'] == resolved['plan_sha256'],
                'plan', 'request or hash')
        summary = read(root / 'analysis/summary.json')
        require(summary['study_id'] == original, 'analysis', 'study identifier')
        reports = {entry['attempt_id']: entry['report'] for entry in summary['selected']}
        require(len(reports) == len(summary['selected']), 'analysis', 'duplicate selected attempt')
        required = set(REQUIRED)
        evidence = []
        runs = set()
        attempts = set()
        for run in manifest['runs']:
            run_id = run['id']
            require(UUID.fullmatch(run_id) and run_id not in runs, 'run', run_id)
            runs.add(run_id)
            selected = False
            for attempt in run['attempts']:
                identifier = attempt['id']
                require(UUID.fullmatch(identifier) and identifier not in attempts, 'attempt', identifier)
                attempts.add(identifier)
                base = f'runs/{run_id}/{identifier}/'
                required.update(base + name for name in ('status.json', 'events.jsonl', 'resources.jsonl'))
                require(read(root / (base + 'status.json')) == attempt and attempt['run_id'] == run_id,
                        'status', identifier)
                names = attempt['files']
                for name, location in names.items():
                    require(name in ORIGINAL or BLOCK.fullmatch(name), 'attempt file', name)
                    expected = base + ('' if name in ORIGINAL else 'observations/') + name
                    require(location == expected and location in files and location not in required, 'attempt file', name)
                    required.add(location)
                if not attempt['selected']:
                    require(identifier not in reports, 'analysis', 'unselected attempt in report')
                    continue
                require(not selected and attempt['phase'] == 'complete' and attempt['validity'] == 'valid', 'status', identifier)
                selected = True
                expected = reports.pop(identifier)
                require(expected['valid'] is True and read(root / names['report.json']) == expected,
                        'analysis', identifier)
                with tempfile.TemporaryDirectory(dir=scratch) as work:
                    directory = Path(work)
                    for name, location in names.items():
                        destination = directory / name
                        destination.parent.mkdir(parents=True, exist_ok=True)
                        os.link(root / location, destination)
                    execution = read(directory / 'plan.json')['manifest']
                    require(execution['study_id'] == original, 'attempt', 'study provenance')
                    params = execution['request']
                    validator = 'complete_report'
                    if params['level'] == 'codec':
                        check_codecs.verify(directory)
                    elif params['placement'] == 'in_process':
                        check_native.verify_attempt(directory)
                    elif params.get('scenario', {}).get('duration_profile') in ('24h', '72h'):
                        from interaction.endurance import metrics
                        from interaction.t01 import duration_trace
                        profile = params['scenario']['duration_profile']
                        summary = read(directory / 'summary.json')
                        duration = summary['endurance']
                        observed = duration['observed_ns']
                        require(observed >= params['timing']['measure_s'] * 10**9, 'duration', 'incomplete')
                        verify_value(metrics(directory, profile) | {'observed_ns': observed}, duration, 'duration')
                        transport = execution['plan']['settings']['transport']['protocol']
                        count, peak, request_bytes, response_bytes, unmatched = duration_trace(
                            directory, transport, params['workload']['direction'])
                        require(count == summary.get('messages' if transport == 'wss' else 'http_requests')
                                and peak == summary['max_in_flight'] and unmatched == summary['trace_unmatched']
                                and str(request_bytes) == summary['request_bytes']
                                and str(response_bytes) == summary['response_bytes'], 'duration', 'trace')
                        validator = large_transport(directory, expected)
                    elif int(expected['planned']) > 10000:
                        validator = large_transport(directory, expected)
                    else:
                        check_transport.verify_attempt(directory)
                    evidence.append({'attempt_id': identifier, 'recomputed': validator})
        require(not reports and set(files) == required and len(evidence) == summary['accepted_runs']
                and len(runs) == summary['runs'] and len(attempts) == summary['attempts'], 'analysis', 'coverage')
        return {'valid': True, 'study_id': original, 'runs': len(runs), 'attempts': len(attempts),
                'accepted_runs': len(evidence), 'verified_attempts': evidence}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive', type=Path)
    args = parser.parse_args()
    try:
        result = verify(args.archive)
    except InvalidArchive as error:
        print(json.dumps({'valid': False, 'field': error.field, 'reason': error.reason}, ensure_ascii=False))
        return 1
    except (OSError, ValueError, KeyError, TypeError, IndexError, sqlite3.Error, zipfile.BadZipFile) as error:
        print(json.dumps({'valid': False, 'field': 'archive', 'reason': str(error)}, ensure_ascii=False))
        return 1
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
