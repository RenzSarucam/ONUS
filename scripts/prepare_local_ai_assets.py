"""Verify official Ollama archive, then extract CPU assets only (no downloads)."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import subprocess
import shutil

ARCHIVE_SHA256 = 'b82649006cb5b54ed1237fa2d1a26a7f939a4fd03150033759acbff7ff315adf'

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    digest = hashlib.sha256()
    with args.archive.open('rb') as source:
        for block in iter(lambda: source.read(8*1024*1024), b''):
            digest.update(block)
    if digest.hexdigest() != ARCHIVE_SHA256:
        raise ValueError('Official Ollama archive SHA256 mismatch')
    names = subprocess.check_output(['tar', '-tf', str(args.archive)], text=True).splitlines()
    for name in names:
        path = PurePosixPath(name)
        if path.is_absolute() or '..' in path.parts:
            raise ValueError('Unsafe runtime archive member')
    args.output.mkdir(parents=True, exist_ok=True)
    extraction = subprocess.run(['tar', '-xf', str(args.archive), '-C', str(args.output),
        '--exclude=*cuda*', '--exclude=*vulkan*', '--exclude=*rocm*', '--exclude=*mlx*'],
        capture_output=True)
    (args.output/'extraction.log').write_bytes(extraction.stderr)
    if extraction.returncode:
        # Windows cannot always create the archive's Unix library symlinks.
        # Materialize only those links from their verified extracted targets.
        listing = subprocess.check_output(['tar', '-tvf', str(args.archive),
            '--exclude=*cuda*', '--exclude=*vulkan*', '--exclude=*rocm*', '--exclude=*mlx*'], text=True)
        links = {}
        root = args.output.resolve()
        for line in listing.splitlines():
            if line.startswith('l') and ' -> ' in line:
                before, target = line.split(' -> ', 1)
                name = before.rsplit(None, 1)[-1]
                destination = (root/name).resolve()
                source = (destination.parent/target.strip()).resolve()
                if not destination.is_relative_to(root) or not source.is_relative_to(root):
                    raise ValueError('Unsafe CPU library link')
                links[destination] = source
        while links:
            ready = [destination for destination, source in links.items() if source.is_file()]
            if not ready:
                raise RuntimeError('Unresolved CPU library link; see extraction.log')
            for destination in ready:
                shutil.copyfile(links.pop(destination), destination)
        for name in names:
            if not any(part in name.lower() for part in ('cuda', 'vulkan', 'rocm', 'mlx')):
                if not (args.output/name).exists():
                    raise RuntimeError('CPU archive extraction incomplete: '+name)
    files = {str(path.relative_to(args.output)).replace('\\', '/'): hashlib.sha256(path.read_bytes()).hexdigest()
             for path in args.output.rglob('*') if path.is_file() and path.name not in ('extraction.log','cpu-assets.json')}
    if 'bin/ollama' not in files or not any(name.startswith('lib/ollama/') for name in files):
        raise ValueError('Official CPU runtime assets missing')
    (args.output/'cpu-assets.json').write_text(json.dumps({'version': '0.40.18',
        'archive_sha256': ARCHIVE_SHA256, 'files': files}, indent=2)+'\n', encoding='utf-8')
    print(json.dumps({'official_cpu_assets_prepared': True, 'files': len(files)}))

if __name__ == '__main__':
    main()
