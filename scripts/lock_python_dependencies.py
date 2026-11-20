"""Render uv-resolved pins into CPython 3.11 Linux wheel/hash locks.

Resolve with uv pip compile --python-version 3.11 --python-platform
x86_64-manylinux_2_28 --only-binary :all: --no-header --no-annotate first.
Pass the resulting file and destination; this also reports PyPI advisories.
No packages are installed. Preserve the resulting lock in source review.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
from urllib.request import urlopen


def wheel_score(filename):
    if not filename.endswith('.whl'):
        return -1
    _, python, abi, platform = filename.rsplit('-', 3)
    if not any(tag in python.split('.') for tag in ('py3', 'py311', 'cp311')):
        # Older stable ABI wheels work with CPython 3.11.
        if abi != 'abi3' or not re.fullmatch(r'cp3\d+', python) or int(python[3:]) > 11:
            return -1
    if platform == 'any.whl':
        return 100
    if not platform.endswith('x86_64.whl') or 'manylinux' not in platform:
        return -1
    if not any(tag.startswith(('manylinux2014_', 'manylinux2010_', 'manylinux1_')) or
               (m := re.match(r'manylinux_2_(\d+)_', tag)) and int(m[1]) <= 28
               for tag in platform.removesuffix('.whl').split('.')):
        return -1
    return 90 if python == 'cp311' else 80


def resolve(line):
    if ' @ ' in line:
        url = line.split(' @ ')[1]
        filename = url.split('/')[-1].split('#')[0]
        name, version = filename.split('-')[:2]
    else:
        name, version = line.split('==')
    with urlopen(f'https://pypi.org/pypi/{name}/{version}/json', timeout=30) as response:
        data = json.load(response)
    choices = sorted(data['urls'], key=lambda x: (wheel_score(x['filename']), x['filename']), reverse=True)
    if not choices or wheel_score(choices[0]['filename']) < 0:
        raise ValueError(f'No supported wheel for {line}')
    wheel = choices[0]
    return (f"{name.lower().replace('_', '-')}=={version} --hash=sha256:{wheel['digests']['sha256']}  # {wheel['url']}",
            [dict(package=name, version=version, id=v['id'], fixed_in=v.get('fixed_in', [])) for v in data.get('vulnerabilities', [])])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('resolved', type=Path)
    parser.add_argument('destination', type=Path)
    args = parser.parse_args()
    pins = [line.strip() for line in args.resolved.read_text().splitlines() if line.strip() and not line.startswith('#')]
    with ThreadPoolExecutor(max_workers=6) as pool:
        rows = list(pool.map(resolve, pins))
    args.destination.write_text('# CPython 3.11 Linux x86_64; manylinux_2_28 compatible wheels only.\n'
                                '# Regenerate using scripts/lock_python_dependencies.py (uv 0.13.9).\n'
                                + '\n'.join(row[0] for row in rows) + '\n')
    advisories = [v for row in rows for v in row[1]]
    print(json.dumps({'packages': len(rows), 'pypi_advisories': advisories}, indent=2))
    return bool(advisories)


if __name__ == '__main__':
    raise SystemExit(main())
