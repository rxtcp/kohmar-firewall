#!/usr/bin/env python3
"""Restore the pinned offline pilot samples from their published URLs."""

import argparse
import hashlib
import json
from pathlib import Path
import shutil
from tempfile import NamedTemporaryFile
from urllib.request import Request, urlopen


def verify(path, item):
    if not path.is_file() or path.stat().st_size != item['bytes']:
        return False
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest() == item['sha256']


def restore(root, item):
    target = root / item['path']
    if not target.resolve().is_relative_to(root):
        raise ValueError(f'path outside the output directory: {item["path"]}')
    if target.is_file() and verify(target, item):
        return
    target.parent.mkdir(parents=True, exist_ok=True)
    headers = {'Accept-Encoding': 'identity'}
    if item.get('prefix'):
        headers['Range'] = f'bytes=0-{item["bytes"] - 1}'
    request = Request(item['source'], headers=headers)
    with NamedTemporaryFile(dir=target.parent, delete=False) as temporary:
        download = Path(temporary.name)
    try:
        with urlopen(request, timeout=40) as response:
            content_range = response.headers.get('Content-Range', '')
            if response.status == 206 and not content_range.startswith('bytes 0-'):
                raise ValueError('the server returned a range starting at a nonzero offset')
            maximum = item['bytes'] if item.get('prefix') else item['bytes'] + 1
            download.write_bytes(response.read(maximum))
        if not verify(download, item):
            raise ValueError(f'size or SHA-256 mismatch: {item["path"]}')
        download.replace(target)
    finally:
        download.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=Path('build/dataset-comparison-depth-data'))
    parser.add_argument('--verify-only', action='store_true')
    args = parser.parse_args()
    root = args.output.resolve()
    spec = Path(__file__).with_name('sources.json')
    files = json.loads(spec.read_text(encoding='utf-8'))['files']
    for item in files:
        if args.verify_only:
            if not verify(root / item['path'], item):
                raise ValueError(f'size or SHA-256 mismatch: {item["path"]}')
        else:
            restore(root, item)
        print(f'OK {item["path"]}')
    if not args.verify_only:
        shutil.copyfile(spec.with_name('pilot.experiment.json'), root / 'pilot.experiment.json')


if __name__ == '__main__':
    main()
