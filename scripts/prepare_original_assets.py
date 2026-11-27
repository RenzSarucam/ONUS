"""Prepare immutable official HTTP template categories; no network or auto-update."""
import argparse
import json
from pathlib import Path, PurePosixPath
import sys
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from original_runtime_inventory import CATEGORIES, file_hash, tree_hash

TEMPLATE_REVISION = 'f2a6d1c61f60b5a2bb639753aad52890a8f06371'
TEMPLATE_ARCHIVE_SHA256 = '248c2a5aa53474c8f275ec3ba3887643f074b8018737138f04d254d56fac3b4f'
WORDLIST_HASHES = {
    'common.txt': '47fb86ca6fb3f97e5491161581900d6d99851fb16764eacddf16aa85617c956a',
    'directories.txt': '2e58212afcc76205e1274e47e22e2550a8ae8a6bd40b893716d9279aca817b60',
}


def prepare_templates(archive, output, expected_sha256):
    if file_hash(archive) != expected_sha256:
        raise ValueError('archive SHA256 mismatch')
    output = Path(output)
    if output.exists():
        raise ValueError('output directory already exists; use a fresh destination')
    selected = []
    with zipfile.ZipFile(archive) as bundle:
        for info in bundle.infolist():
            parts = PurePosixPath(info.filename).parts
            if '..' in parts or PurePosixPath(info.filename).is_absolute() or '\\' in info.filename:
                raise ValueError('unsafe archive path')
            if len(parts) >= 4 and parts[1] == 'http' and parts[2] in CATEGORIES and not info.is_dir():
                if (info.external_attr >> 16) & 0o170000 == 0o120000:
                    raise ValueError('unsafe archive symlink')
                selected.append((info, Path(*parts[2:])))
            elif len(parts) >= 3 and parts[1] == 'helpers' and not info.is_dir():
                if (info.external_attr >> 16) & 0o170000 == 0o120000:
                    raise ValueError('unsafe archive symlink')
                selected.append((info, Path(*parts[1:])))
            elif len(parts) == 2 and parts[1] == 'LICENSE.md':
                selected.append((info, Path('LICENSE.md')))
        present = {path.parts[0] for _, path in selected if path.suffix in ('.yaml', '.yml')}
        if present != set(CATEGORIES):
            raise ValueError('missing template categories: ' + ', '.join(sorted(set(CATEGORIES) - present)))
        for info, relative in selected:
            target = output / 'nuclei' / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(bundle.read(info))
    assets = {'nuclei/' + c: {'sha256': tree_hash(output / 'nuclei' / c)} for c in CATEGORIES}
    assets['nuclei/helpers'] = {'sha256': tree_hash(output / 'nuclei' / 'helpers')}
    assets.update({'wordlists/' + name: {'sha256': digest} for name, digest in WORDLIST_HASHES.items()})
    manifest = {'nuclei_templates': {
        'repository': 'https://github.com/projectdiscovery/nuclei-templates',
        'release': 'v10.1.0', 'revision': TEMPLATE_REVISION, 'archive_sha256': expected_sha256,
        'categories': list(CATEGORIES), 'protocol': 'http',
    }, 'wordlists_source_image': 'sha256:f64cc29361746c3a00a9a274a58e065984ae9e1d05bbd814e9b0dc248c82a7e2',
        'assets': assets}
    (output / 'assets.lock.json').write_text(json.dumps(manifest, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', type=Path, required=True)
    parser.add_argument('--sha256', choices=[TEMPLATE_ARCHIVE_SHA256], default=TEMPLATE_ARCHIVE_SHA256)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(prepare_templates(args.archive, args.output, args.sha256), indent=2))


if __name__ == '__main__':
    main()
