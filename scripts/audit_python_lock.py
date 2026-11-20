"""Check every exact pin in one or more locks against current PyPI advisories."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import sys
from urllib.request import urlopen


def inspect(pin):
    name, version = pin
    with urlopen(f'https://pypi.org/pypi/{name}/{version}/json', timeout=30) as response:
        data = json.load(response)
    return [dict(package=name, version=version, id=v['id']) for v in data.get('vulnerabilities', [])]


def main(paths):
    pins = set()
    for path in paths:
        for line in Path(path).read_text().splitlines():
            if not line or line.startswith('#'):
                continue
            match = re.fullmatch(r'([\w-]+)==([^ ]+) --hash=sha256:[0-9a-f]{64}  # https://files.pythonhosted.org/\S+', line)
            if not match:
                raise ValueError(f'Unexpected unhashed requirement in {path}')
            pins.add(match.groups())
    with ThreadPoolExecutor(max_workers=6) as pool:
        advisories = [v for result in pool.map(inspect, sorted(pins)) for v in result]
    print(json.dumps({'exact_pins': len(pins), 'pypi_advisories': advisories}, indent=2))
    return bool(advisories)


if __name__ == '__main__':
    raise SystemExit(main(sys.argv[1:]))
