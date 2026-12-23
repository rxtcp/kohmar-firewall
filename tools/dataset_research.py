#!/usr/bin/env python3
"""Run isolated file-based profile transfer and threshold research."""

import argparse
from collections import defaultdict
import json
import math
from pathlib import Path
import shutil
import subprocess
import tempfile

from dataset_evaluation import (DETECTORS, EvaluationSlices, Run, fingerprint, read_experiment,
                                read_zeek, report, validate_captures)

PREDICTORS = ('http', 'ftp', 'https', 'ssh', 'telnet', 'common')
PROFILE_FILES = ('ads.settings', 'flow.samples', *(name + '.samples' for name in PREDICTORS))
THRESHOLDS = {'pst': ('tcp_anomaly_limit', 6, 100), 'som': ('flow_anomaly_limit', 0, 100)}


def load(path):
    return json.loads(path.read_text(encoding='utf-8'))


def save(path, data):
    path.write_text(json.dumps(data, indent=2, sort_keys=True, allow_nan=False) + '\n', encoding='utf-8')


def freeze(manifest, destination):
    validate_captures(manifest)
    captures = read_experiment(manifest)
    for entry in captures:
        entry['pcap'] = str((manifest.parent / entry['pcap']).resolve())
        if 'zeek' in entry:
            entry['zeek'] = str((manifest.parent / entry['zeek']).resolve())
            entry['zeek_sha256'] = fingerprint(Path(entry['zeek']))
    save(destination, {'format_version': 1, 'captures': captures})


def selection(protocol, dataset, split):
    manifest = load(protocol)
    if manifest['format_version'] != 1:
        raise ValueError('unsupported research protocol')
    entries = [entry for entry in manifest['captures'] if (entry['dataset'], entry['split']) == (dataset, split)]
    if not entries or len({(entry['version'], entry['label_format']) for entry in entries}) != 1:
        raise ValueError(f'{dataset}/{split}: expected captures from one dataset version and annotation format')
    for entry in entries:
        if fingerprint(Path(entry['pcap'])) != entry['pcap_sha256'] or (
                'zeek' in entry and fingerprint(Path(entry['zeek'])) != entry['zeek_sha256']):
            raise ValueError(f'{entry["id"]}: input differs from the frozen protocol')
    return entries


def snapshot(profile):
    return {name: fingerprint(profile / name) for name in PROFILE_FILES}


def score(evaluator, entry, profile, destination, training=False):
    arguments = [evaluator, 'score', '--pcap', entry['pcap'], '--capture', entry['id'],
                 '--profile', profile, '--output', destination]
    if entry['label_format'] == 'zeek':
        arguments.append('--packets')
    if training:
        arguments.append('--training-features')
    subprocess.run(arguments, check=True, stdout=subprocess.DEVNULL)
    return Run.load(destination.parent, dict(entry, run=destination.name))


def trainable(entry):
    if entry['label_format'] == 'scenario':
        return entry['label'].lower() == 'benign'
    if not entry.get('benign_capture'):
        return False
    flows, _, counts = read_zeek(Path(entry['zeek']))
    return bool(flows and not counts['incomplete'] and all(flow.label is False for flow in flows.values()))


def training_identity(entry):
    return {key: entry[key] for key in ('id', 'group', 'split', 'pcap_sha256', 'zeek_sha256',
                                       'source_capture', 'device', 'dependency_group') if key in entry}


def prepare(protocol, dataset, template, evaluator, output):
    selected = selection(protocol, dataset, 'train')
    entries = [entry for entry in selected if trainable(entry)]
    if not entries:
        raise ValueError(f'{dataset}/train: no eligible wholly benign captures')
    extractor = snapshot(template)
    with tempfile.TemporaryDirectory(prefix='.profile-', dir=output.parent) as temp:
        root = Path(temp)
        sequences = defaultdict(list)
        windows = []
        coverage = []
        configuration = None
        for index, entry in enumerate(entries):
            run = score(evaluator, entry, template, root / f'features-{index}', training=True)
            parameters = run.info['parameters']
            descriptor = (run.info['feature_version'], parameters)
            if configuration is not None and descriptor != configuration:
                raise ValueError('incompatible extractor feature versions')
            configuration = descriptor
            sessions = {}
            count_windows = 0
            for row in run.scores():
                if row['detector'] == 'pst':
                    # Each scored window is in the exact state alphabet used by packet replay.
                    states = row['training_states']
                    if states and all('0' <= value <= 'o' for value in states):
                        sessions[row['training_predictor'], row['session_id']] = states
                elif row['reason'] != 'eof':
                    coefficients = row['training_coefficients']
                    if len(coefficients) != parameters['som_features'] or not all(map(math.isfinite, coefficients)):
                        raise ValueError('invalid SOM feature vector')
                    if len(windows) < 512:
                        windows.append(coefficients)
                        count_windows += 1
            for (predictor, _), states in sessions.items():
                if 1 <= predictor <= len(PREDICTORS) and len(sequences[predictor]) < 4096:
                    sequences[predictor].append(states)
            coverage.append({'capture': entry['id'], 'sessions': len(sessions), 'retained_windows': count_windows})
        pooled = [states for key in sorted(sequences) for states in sequences[key]][:4096]
        if not pooled:
            raise ValueError(f'{dataset}/train: PST has no usable TCP sessions')
        if not windows:
            raise ValueError(f'{dataset}/train: SOM has no usable non-EOF windows')
        profile = root / 'profile'
        fallback = []
        pst = {}
        for predictor, name in enumerate(PREDICTORS, 1):
            chosen = sequences[predictor]
            if not chosen:
                chosen = pooled
                fallback.append(name)
            pst[name] = chosen
        features = root / 'training.json'
        save(features, {'format_version': 1, 'dimension': parameters['som_features'],
                        'reference_window': parameters['som_reference_window'], 'som': windows, 'pst': pst})
        subprocess.run([evaluator, 'write-profile', '--feature-file', features, '--profile', template,
                        '--output', profile], check=True)
        # Loading the written files with the real evaluator validates both native sample formats.
        verification = score(evaluator, entries[0], profile, root / 'profile-verification')
        if (verification.info['feature_version'], verification.info['parameters']) != configuration:
            raise ValueError('trained profile changed the feature configuration')
        save(profile / 'profile.json', {
            'format_version': 1, 'dataset': dataset, 'version': entries[0]['version'],
            'protocol_sha256': fingerprint(protocol), 'feature_version': configuration[0],
            'parameters': parameters, 'evaluator_sha256': fingerprint(evaluator), 'revision': verification.info['revision'],
            'training': [training_identity(entry) for entry in entries], 'coverage': coverage, 'excluded': len(selected) - len(entries),
            'recipe': 'whole-benign-replay-v1', 'unseen_pst_predictors_use_pooled_training': fallback,
            'extractor_sha256': extractor, 'files': snapshot(profile),
        })
        if output.exists():
            raise ValueError(f'{output} already exists')
        profile.rename(output)


def verified_profile(profile, protocol, dataset, evaluator):
    passport = load(profile / 'profile.json')
    if (passport['format_version'] != 1 or passport['dataset'] != dataset or
            passport['protocol_sha256'] != fingerprint(protocol) or passport['files'] != snapshot(profile)
            or passport['evaluator_sha256'] != fingerprint(evaluator)):
        raise ValueError(f'{profile}: profile provenance does not match the frozen study')
    eligible = {entry['id']: training_identity(entry) for entry in load(protocol)['captures']
                if (entry['dataset'], entry['version'], entry['split']) == (dataset, passport['version'], 'train')}
    training = passport['training']
    if (not training or len({entry['id'] for entry in training}) != len(training) or
            any(eligible.get(entry['id']) != entry for entry in training)):
        raise ValueError(f'{profile}: training records are absent from the source split')
    return passport


def evaluate(evaluator, entries, profile, destination):
    destination.mkdir()
    run_entries = []
    for index, entry in enumerate(entries):
        name = f'run-{index}'
        score(evaluator, entry, profile, destination / name)
        run_entries.append(dict(entry, run=name))
    manifest = destination / 'manifest.json'
    save(manifest, {'format_version': 1, 'captures': run_entries})
    slices = EvaluationSlices()
    details_path = destination / 'details.jsonl'
    with details_path.open('w', encoding='utf-8') as stream:
        stream.write('{"format_version":1,"type":"header"}\n')
        aggregate = report(manifest, entries[0]['dataset'], entries[0]['split'],
                           details=lambda row: stream.write(json.dumps(row, allow_nan=False) + '\n'), slices=slices)
    # The portable artifacts need identities, not workstation paths.
    for capture in aggregate['captures']:
        for field in ('pcap', 'zeek'):
            if field in capture:
                capture[field] = Path(capture[field]).name
    metrics = destination / 'metrics.json'
    save(metrics, aggregate)
    save(destination / 'slices.json', slices.report(aggregate, fingerprint(metrics)))
    return aggregate


def capture_slices(protocol, dataset, split, profile, evaluator, pst_threshold, som_threshold, output):
    entries = selection(protocol, dataset, split)
    with tempfile.TemporaryDirectory(prefix='.pilot-', dir=output.parent) as temp:
        for detector, value in (('pst', pst_threshold), ('som', som_threshold)):
            if value is not None:
                staged = Path(temp) / detector
                threshold_profile(profile, staged, detector, value)
                profile = staged
        result = evaluate(evaluator, entries, profile, output)
        for detector, value in (('pst', pst_threshold), ('som', som_threshold)):
            if value is not None and result['detectors'][detector]['threshold'] != value:
                raise ValueError(f'{detector}: requested threshold was not applied')


def point(summary, detector):
    metrics = summary['detectors'][detector]
    return {name: metrics[name]['value'] for name in ('f1', 'precision', 'recall', 'false_alerts_per_hour')} | {
        'threshold': metrics['threshold'], 'eligible': metrics['eligible'], 'scored': metrics['scored'],
        'latency': metrics['latency'], 'confusion': metrics['confusion'], 'unit': metrics['unit'],
    }


def difference(control, candidate):
    a, b = control['f1'], candidate['f1']
    return (b - a) * 100 if a is not None and b is not None else None


def transfer(protocol, datasets, profiles, evaluator, output):
    if len(set(datasets)) != 2:
        raise ValueError('transfer requires two different datasets')
    passports = [verified_profile(profile, protocol, dataset, evaluator)
                 for dataset, profile in zip(datasets, profiles)]
    output.mkdir()
    comparisons = []
    for target, dataset in enumerate(datasets):
        inputs = selection(protocol, dataset, 'test')
        paths = [f'target-{target}/local', f'target-{target}/transfer']
        (output / f'target-{target}').mkdir()
        first = evaluate(evaluator, inputs, profiles[target], output / paths[0])
        second = evaluate(evaluator, inputs, profiles[1 - target], output / paths[1])
        a, b = (item['comparison'] for item in (first, second))
        for field in ('feature_version', 'parameters', 'thresholds', 'evaluator_sha256'):
            if a['configuration'][field] != b['configuration'][field]:
                raise ValueError(f'{dataset}: transfer differs in {field}')
        comparisons.append({
            'target': dataset, 'source': datasets[1 - target], 'groups': len({item['group'] for item in inputs}),
            'control_profile': f'profile-{target}.json', 'candidate_profile': f'profile-{1 - target}.json',
            'control_training_groups': len({item['group'] for item in passports[target]['training']}),
            'candidate_training_groups': len({item['group'] for item in passports[1 - target]['training']}),
            'control_report': paths[0] + '/metrics.json', 'candidate_report': paths[1] + '/metrics.json',
            'detectors': {name: {
                'control': point(first, name), 'candidate': point(second, name),
                'f1_delta_pp': difference(point(first, name), point(second, name))
                if a['units'][name]['sha256'] == b['units'][name]['sha256'] else None,
            } for name in DETECTORS},
        })
    for index, passport in enumerate(passports):
        save(output / f'profile-{index}.json', passport)
    save(output / 'depth-study.json', {'format_version': 1, 'kind': 'transfer', 'comparisons': comparisons})


def validate_threshold(detector, value):
    _, minimum, maximum = THRESHOLDS[detector]
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f'{detector}: threshold must be an integer in [{minimum}, {maximum}]')


def threshold_profile(profile, output, detector, threshold):
    validate_threshold(detector, threshold)
    output.mkdir()
    setting = THRESHOLDS[detector][0]
    for name in PROFILE_FILES:
        if name != 'ads.settings':
            shutil.copyfile(profile / name, output / name)
            continue
        text = (profile / name).read_text(encoding='utf-8')
        lines = [f'{setting}={threshold}']
        section = ''
        for line in text.splitlines():
            value = line.strip()
            if value.startswith('[') and value.endswith(']'):
                section = value
            if section in ('', '[General]') and value.partition('=')[0].strip() == setting:
                continue
            lines.append(line)
        (output / name).write_text('\n'.join(lines) + '\n', encoding='utf-8')


def choose(points, max_rate, min_recall):
    eligible = [row for row in points if row['f1'] is not None and row['false_alerts_per_hour'] is not None
                and row['false_alerts_per_hour'] <= max_rate and
                (min_recall is None or row['recall'] is not None and row['recall'] >= min_recall)]
    return max(eligible, key=lambda row: (row['f1'], -row['false_alerts_per_hour'], row['threshold'])) if eligible else None


def threshold_run(evaluator, entries, profile, destination, detector, value):
    with tempfile.TemporaryDirectory(prefix='.threshold-', dir=destination.parent) as temporary:
        staged = Path(temporary) / 'profile'
        threshold_profile(profile, staged, detector, value)
        result = evaluate(evaluator, entries, staged, destination)
    if result['detectors'][detector]['threshold'] != value:
        raise ValueError('requested threshold was not applied')
    return result


def calibrate(protocol, source, validation, target, profile, evaluator, detector, grid, baseline,
              max_rate, min_recall, output):
    verified_profile(profile, protocol, source, evaluator)
    if validation not in (source, target):
        raise ValueError('validation must belong to the source or target dataset')
    if (not math.isfinite(max_rate) or max_rate < 0 or
            min_recall is not None and not 0 <= min_recall <= 1):
        raise ValueError('invalid selection constraints')
    for value in (*grid, baseline):
        validate_threshold(detector, value)
    entries = selection(protocol, validation, 'validation')
    output.mkdir()
    control = evaluate(evaluator, entries, profile, output / 'validation-control')
    if control['detectors'][detector]['threshold'] != baseline:
        raise ValueError('the baseline threshold differs from the original profile')
    points = []
    for number in sorted(set(grid)):
        directory = f'validation-{number}'
        result = threshold_run(evaluator, entries, profile, output / directory, detector, number)
        points.append(dict(point(result, detector), report=directory + '/metrics.json'))
    selected = choose(points, max_rate, min_recall)
    save(output / 'depth-study.json', {
        'format_version': 1, 'kind': 'threshold', 'detector': detector, 'source': source, 'target': target,
        'validation': validation, 'validation_split': 'validation', 'test_split': 'test',
        'protocol_sha256': fingerprint(protocol), 'profile_sha256': snapshot(profile),
        'baseline': baseline, 'baseline_report': 'validation-control/metrics.json',
        'max_rate': max_rate, 'min_recall': min_recall, 'grid': points,
        'rule': 'max-f1-cap-min-recall-then-min-rate-then-max-threshold-v1',
        'selected': selected['threshold'] if selected else None,
        'reason': None if selected else 'no_feasible_threshold',
    })


def test_threshold(protocol, profile, evaluator, calibration, output):
    fixed = load(calibration)
    if (fixed['format_version'] != 1 or fixed['kind'] != 'threshold' or
            fixed['protocol_sha256'] != fingerprint(protocol) or fixed['profile_sha256'] != snapshot(profile)):
        raise ValueError('calibration is bound to another protocol or profile')
    verified_profile(profile, protocol, fixed['source'], evaluator)
    if fixed['selected'] is None:
        raise ValueError('validation found no feasible threshold')
    planned = choose(fixed['grid'], fixed['max_rate'], fixed['min_recall'])
    if not planned or planned['threshold'] != fixed['selected']:
        raise ValueError('the frozen selection does not match the validation rule')
    inputs = selection(protocol, fixed['target'], 'test')
    output.mkdir()
    detector = fixed['detector']
    control = threshold_run(evaluator, inputs, profile, output / 'control', detector, fixed['baseline'])
    candidate = threshold_run(evaluator, inputs, profile, output / 'candidate', detector, fixed['selected'])
    a, b = point(control, detector), point(candidate, detector)
    save(output / 'depth-study.json', dict(fixed, calibration_sha256=fingerprint(calibration), test={
        'control_report': 'control/metrics.json', 'candidate_report': 'candidate/metrics.json',
        'control': a, 'candidate': b, 'f1_delta_pp': difference(a, b),
    }))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    setup = commands.add_parser('freeze')
    setup.add_argument('manifest', type=Path)
    setup.add_argument('destination', type=Path)
    pilot = commands.add_parser('slices')
    prep = commands.add_parser('prepare')
    study = commands.add_parser('transfer')
    validation = commands.add_parser('calibrate')
    testing = commands.add_parser('test-threshold')
    for command in (pilot, prep, study, validation, testing):
        command.add_argument('protocol', type=Path)
        command.add_argument('--evaluator', type=Path, required=True)
        command.add_argument('--output', type=Path, required=True)
    pilot.add_argument('--dataset', required=True)
    pilot.add_argument('--split', choices=('train', 'validation', 'test'), default='test')
    pilot.add_argument('--profile', type=Path, required=True)
    pilot.add_argument('--pst-threshold', type=int)
    pilot.add_argument('--som-threshold', type=int)
    prep.add_argument('--dataset', required=True)
    prep.add_argument('--template', type=Path, required=True)
    study.add_argument('--datasets', nargs=2, required=True)
    study.add_argument('--profiles', nargs=2, type=Path, required=True)
    for command in (validation, testing):
        command.add_argument('--profile', type=Path, required=True)
    validation.add_argument('--source', required=True)
    validation.add_argument('--validation', required=True)
    validation.add_argument('--target', required=True)
    validation.add_argument('--detector', choices=DETECTORS, required=True)
    validation.add_argument('--grid', nargs='+', type=int, required=True)
    validation.add_argument('--baseline', type=int, required=True)
    validation.add_argument('--max-rate', type=float, required=True)
    validation.add_argument('--min-recall', type=float)
    testing.add_argument('--calibration', type=Path, required=True)
    args = vars(parser.parse_args())
    command = args.pop('command')
    try:
        if 'output' in args:
            args['output'] = args['output'].resolve()
            if args['output'].exists():
                raise ValueError(f'{args["output"]} already exists')
        {'freeze': freeze, 'slices': capture_slices, 'prepare': prepare, 'transfer': transfer,
         'calibrate': calibrate, 'test-threshold': test_threshold}[command](**args)
    except (OSError, KeyError, TypeError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f'{error}\n')


if __name__ == '__main__':
    main()
