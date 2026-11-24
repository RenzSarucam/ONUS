"""Inspect immutable snapshot metadata; optionally require current freshness."""
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import hashlib
import json
from urllib.request import urlopen

SOURCES = [("debian", "trixie"), ("debian", "trixie-updates"),
           ("debian-security", "trixie-security")]
SNAPSHOT = "20261117T000000Z"


def inspect(*, require_fresh=False):
    results = []
    for archive, suite in SOURCES:
        url = f"https://snapshot.debian.org/archive/{archive}/{SNAPSHOT}/dists/{suite}/InRelease"
        with urlopen(url, timeout=20) as response:
            raw = response.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise ValueError("Metadata exceeds limit")
        fields = dict(line.split(": ", 1) for line in raw.decode().splitlines() if ": " in line)
        if fields.get("Codename") != suite:
            raise ValueError("Unexpected snapshot suite")
        expiry = fields.get("Valid-Until")
        expired = bool(expiry and parsedate_to_datetime(expiry) <= datetime.now(timezone.utc))
        if require_fresh and expired:
            raise ValueError("Snapshot metadata expired, review a new snapshot")
        results.append({"suite": suite, "url": url, "date": fields["Date"],
                        "valid_until": expiry, "expired": expired, "sha256": hashlib.sha256(raw).hexdigest()})
    return results


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--require-fresh', action='store_true', help='Reject expired metadata when reviewing a newer snapshot')
    args = parser.parse_args()
    print(json.dumps(inspect(require_fresh=args.require_fresh), indent=2))
