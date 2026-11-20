"""Stage hash-checked archives for the acceptance dependency installation. No Docker commands."""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import re
import shutil
import tempfile
import time
from urllib.parse import urlsplit
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parents[1]
CHUNK = 1024 * 1024


def fetch(url, target, algorithm, digest, cached=None):
    if urlsplit(url).hostname not in {"files.pythonhosted.org", "registry.npmjs.org"} or not url.startswith("https://"):
        raise ValueError("Unexpected archive host")
    if target.exists():
        with target.open("rb") as file:
            if hashlib.file_digest(file, algorithm).hexdigest() == digest:
                return
        raise ValueError("Existing archive digest mismatch")
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as tmp:
        name = Path(tmp.name)
    try:
        if cached and cached.is_file():
            shutil.copyfile(cached, name)
        else:
            offset, total = 0, None
            with name.open("wb") as output:
                while total is None or offset < total:
                    stop = offset + CHUNK - 1
                    for attempt in range(4):
                        try:
                            request = Request(url, headers={"Range": f"bytes={offset}-{stop}"})
                            with urlopen(request, timeout=30) as response:
                                if response.status == 200 and offset == 0:
                                    total = int(response.headers["Content-Length"])
                                    expected = total
                                else:
                                    match = re.fullmatch(r"bytes (\d+)-(\d+)/(\d+)", response.headers.get("Content-Range", ""))
                                    if response.status != 206 or not match:
                                        raise ValueError("Invalid ranged response")
                                    start, end, length = map(int, match.groups())
                                    if start != offset or end != min(stop, length - 1) or total not in (None, length):
                                        raise ValueError("Archive range mismatch")
                                    total, expected = length, end - start + 1
                                if not 0 < total <= 256 * 1024**2:
                                    raise ValueError("Unexpected archive length")
                                block = response.read(expected + 1)
                                if len(block) != expected:
                                    raise OSError("Incomplete archive range")
                            break
                        except OSError:
                            if attempt == 3:
                                raise
                            time.sleep(1 + attempt)
                    output.write(block)
                    offset += len(block)
        with name.open("rb") as file:
            if hashlib.file_digest(file, algorithm).hexdigest() != digest:
                raise ValueError("Downloaded archive digest mismatch")
        name.replace(target)
    finally:
        name.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--npm-cache", type=Path, action="append", default=[])
    args = parser.parse_args()
    args.folder.mkdir(exist_ok=True, parents=True)
    tasks = {}
    for entry in json.loads((ROOT / "frontend/package-lock.json").read_text())["packages"].values():
        if not entry.get("resolved"):
            continue
        if not any(os in entry.get("os", [os]) for os in ("linux", "win32")) or "x64" not in entry.get("cpu", ["x64"]):
            continue
        alg, value = entry["integrity"].split("-", 1)
        if alg != "sha512":
            raise ValueError("Expected SHA-512 lockfile integrity")
        digest = base64.b64decode(value, validate=True).hex()
        location = Path("_cacache/content-v2/sha512") / digest[:2] / digest[2:4] / digest[4:]
        cached = next((p / location for p in args.npm_cache if (p / location).is_file()), None)
        tasks[digest] = (entry["resolved"], args.folder / (digest + ".tgz"), alg, digest, cached)
    for line in (ROOT / "backend/requirements-sqlalchemy.txt").read_text().splitlines():
        if line.startswith("SQLAlchemy @ "):
            url, digest = line.split()[2].split("#sha256=")
            tasks[digest] = (url, args.folder / Path(urlsplit(url).path).name, "sha256", digest)
    for lock in ("backend/requirements-acceptance.lock", "backend/tool_runtime/requirements-zap.lock"):
        for line in (ROOT / lock).read_text().splitlines():
            if not line or line.startswith("#"):
                continue
            pin, url = line.split("  # ")
            digest = pin.split("--hash=sha256:")[1]
            tasks[digest] = (url, args.folder / Path(urlsplit(url).path).name, "sha256", digest)
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(lambda args: fetch(*args), tasks.values()))
    print(f"{len(tasks)} archives verified, {sum(args[1].stat().st_size for args in tasks.values())} bytes")


if __name__ == "__main__":
    main()
