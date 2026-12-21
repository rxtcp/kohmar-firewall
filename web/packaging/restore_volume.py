"""Extract a web-data backup into a new Compose volume."""

from pathlib import Path, PurePosixPath
import sys
import tarfile


def main():
    target = Path('/var/lib/kohmar-web')
    if any(target.iterdir()):
        raise RuntimeError('The destination web volume is not empty')
    seen = set()
    with tarfile.open(fileobj=sys.stdin.buffer, mode='r|gz') as volume:
        for entry in volume:
            path = PurePosixPath(entry.name)
            if not path.parts and entry.isdir():
                continue
            if (path.is_absolute() or '..' in path.parts or path in seen
                    or not (entry.isfile() or entry.isdir())):
                raise RuntimeError(f'Unsupported volume entry: {entry.name}')
            seen.add(path)
            volume.extract(entry, path=target, filter='data')


if __name__ == '__main__':
    main()
