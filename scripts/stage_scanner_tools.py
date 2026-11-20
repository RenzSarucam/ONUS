"""Stage only pinned, hash-verified Linux tools outside the source checkout."""
import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import tarfile
from urllib.parse import urlsplit
from urllib.request import urlopen
import zipfile

ROOT = Path(__file__).resolve().parents[1]
MAX_ARCHIVE = 128*1024*1024
MAX_BINARY = 256*1024*1024


def stage(entry, raw, name, folder):
    if len(raw) > MAX_ARCHIVE or hashlib.sha256(raw).hexdigest() != entry["sha256"]:
        raise ValueError("Scanner archive failed integrity verification")
    folder = Path(folder).resolve()
    if name == "nikto":
        with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
            members = archive.getmembers()
            for member in members:
                parts = PurePosixPath(member.name).parts
                if (not parts or PurePosixPath(member.name).is_absolute() or ".." in parts
                        or "\\" in member.name or not (member.isfile() or member.isdir())):
                    raise ValueError("Unsafe scanner archive member")
            total = sum(m.size for m in members)
            if total > MAX_ARCHIVE:
                raise ValueError("Expanded archive exceeds budget")
            for member in members:
                if not member.isfile():
                    continue
                path = folder / "nikto" / Path(*PurePosixPath(member.name).parts[1:])
                if not path.is_relative_to(folder / "nikto"):
                    raise ValueError("Archive escaped staging directory")
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(archive.extractfile(member).read())
    else:
        if entry["url"].endswith(".zip"):
            with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                members = [m for m in archive.infolist() if m.filename == entry["binary"]]
                if len(members) != 1 or members[0].file_size > MAX_BINARY:
                    raise ValueError("Expected one bounded scanner binary")
                binary = archive.read(members[0])
        else:
            with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
                members = [m for m in archive.getmembers() if m.name == entry["binary"] and m.isfile()]
                if len(members) != 1 or members[0].size > MAX_BINARY:
                    raise ValueError("Expected one bounded scanner binary")
                binary = archive.extractfile(members[0]).read()
        path = folder / "bin" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(binary)
        path.chmod(0o755)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    args = parser.parse_args()
    folder = args.folder.resolve()
    if folder == ROOT or ROOT in folder.parents:
        parser.error("Choose a staging directory outside the checkout")
    manifest = json.loads((ROOT / "backend/tool_runtime/assets.json").read_text())
    cache = folder.with_name(folder.name+"-archives")
    cache.mkdir(parents=True, exist_ok=True)
    for name, entry in manifest.items():
        url = urlsplit(entry["url"])
        if url.scheme != "https" or url.hostname not in {"github.com", "codeload.github.com"}:
            raise ValueError("Unexpected scanner archive source")
        cached = cache / entry["sha256"]
        if cached.is_file():
            if cached.stat().st_size > MAX_ARCHIVE:
                raise ValueError("Cached archive exceeds budget")
            raw = cached.read_bytes()
        else:
            with urlopen(entry["url"], timeout=60) as response:
                raw = response.read(MAX_ARCHIVE+1)
            if len(raw) > MAX_ARCHIVE or hashlib.sha256(raw).hexdigest() != entry["sha256"]:
                raise ValueError("Scanner archive failed integrity verification")
            cached.write_bytes(raw)
        stage(entry, raw, name, folder)
        print(f"Verified {name} {entry['version']}")
    (folder / "assets.json").write_text(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
