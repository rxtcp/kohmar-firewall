"""Exercise the full offline workflow with disjoint captures and real ADS replay."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest

from pcap_fixture import ASSETS, SECOND, START, ethernet, pcap, tcp, udp

EVAL = Path(sys.argv.pop(1)).resolve()
TOOLS = Path(__file__).resolve().parents[1] / 'tools'
sys.path.insert(0, str(TOOLS))
from dataset_evaluation import EvaluationSlices, Metrics, fingerprint  # noqa: E402
from dataset_research import choose, difference  # noqa: E402


class ResearchTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def cli(self, *args, ok=True):
        result = subprocess.run([sys.executable, TOOLS / 'dataset_research.py', *args], capture_output=True, text=True)
        self.assertEqual(result.returncode == 0, ok, result.stderr)
        return result

    def manifest(self):
        captures = []
        for dataset, flags in [('dataset-a', (2, 18, 16, 16)), ('dataset-b', (2, 18, 24, 17))]:
            for split in ('train', 'validation', 'test'):
                for label in ('benign', 'malicious') if split != 'train' else ('benign',):
                    name = f'{dataset}-{split}-{label}'
                    timestamp = START + len(captures) * 70 * SECOND
                    records = [tcp(flag, seq=index, reverse=index == 1) for index, flag in enumerate(flags)]
                    records += [udp(source_port=53 if label == 'benign' else 54)] * 42
                    if dataset == 'dataset-b':
                        records[8:15] = [tcp(16, seq=10)] * 7
                    pcap(self.root / f'{name}.pcap', [(timestamp + index * (SECOND // 20), ethernet(frame))
                                                     for index, frame in enumerate(records)])
                    captures.append(dict(id=name, dataset=dataset, version='1', label_format='scenario', group=name,
                                         split=split, pcap=f'{name}.pcap', run=name, label_source='fixture',
                                         label_version='1', label=label))
        return {'format_version': 1, 'captures': captures}

    def test_transfer_and_frozen_threshold(self):
        original = self.root / 'manifest.json'
        manifest = self.manifest()
        original.write_text(json.dumps(manifest))
        protocol = self.root / 'protocol.json'
        self.cli('freeze', original, protocol)
        a, b = self.root / 'a', self.root / 'b'
        for dataset, profile in [('dataset-a', a), ('dataset-b', b), ('dataset-a', self.root / 'a-repeat')]:
            self.cli('prepare', protocol, '--dataset', dataset, '--template', ASSETS, '--evaluator', EVAL,
                     '--output', profile)
        self.assertEqual((a / 'profile.json').read_bytes(), (self.root / 'a-repeat/profile.json').read_bytes())
        self.assertNotEqual(fingerprint(a / 'http.samples'), fingerprint(b / 'http.samples'))
        self.assertNotEqual(fingerprint(a / 'flow.samples'), fingerprint(b / 'flow.samples'))
        transfer = self.root / 'transfer'
        self.cli('transfer', protocol, '--datasets', 'dataset-a', 'dataset-b', '--profiles', a, b,
                 '--evaluator', EVAL, '--output', transfer)
        study = json.loads((transfer / 'depth-study.json').read_text())
        self.assertEqual(len(study['comparisons']), 2)
        for pair in study['comparisons']:
            first, second = [json.loads((transfer / pair[f'{name}_report']).read_text())
                             for name in ('control', 'candidate')]
            self.assertEqual(first['comparison']['cohort'], second['comparison']['cohort'])
            self.assertEqual(first['split'], 'test')
            self.assertNotEqual(first['profile_sha256'], second['profile_sha256'])
            for name in ('control', 'candidate'):
                path = transfer / pair[f'{name}_report']
                self.assertEqual(json.loads(path.with_name('slices.json').read_text())['report_sha256'], fingerprint(path))
        for detector in ('pst', 'som'):
            directory = self.root / f'calibration-{detector}'
            hidden = [self.root / item['pcap'] for item in manifest['captures'] if item['split'] == 'test']
            for path in hidden:
                path.rename(path.with_suffix('.hidden'))
            try:
                self.cli('calibrate', protocol, '--profile', a, '--source', 'dataset-a', '--validation', 'dataset-b',
                         '--target', 'dataset-b', '--detector', detector, '--grid', '20', '30', '40',
                         '--baseline', '40' if detector == 'pst' else '21', '--max-rate', '20000',
                         '--evaluator', EVAL, '--output', directory)
            finally:
                for path in hidden:
                    path.with_suffix('.hidden').rename(path)
            frozen = directory / 'depth-study.json'
            before = frozen.read_bytes()
            output = self.root / f'test-{detector}'
            self.cli('test-threshold', protocol, '--profile', a, '--calibration', frozen, '--evaluator', EVAL,
                     '--output', output)
            self.assertEqual(before, frozen.read_bytes())
            self.assertEqual(json.loads((output / 'depth-study.json').read_text())['calibration_sha256'], fingerprint(frozen))

    def test_freeze_rejects_reused_source_between_datasets(self):
        manifest = self.manifest()
        manifest['captures'][0]['source_capture'] = manifest['captures'][-1]['source_capture'] = 'one-session'
        original = self.root / 'manifest.json'
        original.write_text(json.dumps(manifest))
        result = self.cli('freeze', original, self.root / 'protocol.json', ok=False)
        self.assertIn('source_capture crosses', result.stderr)

    def test_selection_and_pooled_rate(self):
        points = [{'threshold': threshold, 'f1': f1, 'false_alerts_per_hour': rate, 'recall': 0.9}
                  for threshold, f1, rate in ((20, 0.80, 12), (30, 0.76, 5), (40, 0.58, 3))]
        self.assertEqual(choose(points, 6, 0.8)['threshold'], 30)
        self.assertAlmostEqual(difference({'f1': 0.80}, {'f1': 0.70}), -10)
        points[-1]['f1'] = points[-2]['f1']
        self.assertEqual(choose(points, 6, None)['threshold'], 40)
        points[-1]['false_alerts_per_hour'] = points[-2]['false_alerts_per_hour']
        self.assertEqual(choose(points, 6, None)['threshold'], 40)
        self.assertIsNone(choose(points, 2, None))
        self.assertIsNone(choose([dict(points[-1], f1=None)], 6, None))
        left = Metrics(benign_alerts=4, benign_exposure=3600 * SECOND)
        right = Metrics(benign_alerts=2, benign_exposure=10800 * SECOND)
        left.merge(right)
        self.assertEqual(left.report()['false_alerts_per_hour']['value'], 1.5)
        self.assertIsNone(Metrics().report()['false_alerts_per_hour']['value'])
        slices = EvaluationSlices()
        for group, device, source in [('first', 'left', 'one'), ('bridge', 'right', 'one'), ('last', 'right', 'two')]:
            entry = dict(id=group, group=group, device=device, source_capture=source, pcap_sha256=group)
            slices.add_group([SimpleNamespace(entry=entry)], {'pst': Metrics(), 'som': Metrics()})
        self.assertEqual(len(slices.clusters()), 1)


if __name__ == '__main__':
    unittest.main()
