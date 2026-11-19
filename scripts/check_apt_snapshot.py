"""Read snapshot metadata without installing packages or creating Docker resources."""
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import hashlib
import json
from urllib.request import urlopen

SOURCES = [("debian", "trixie"), ("debian", "trixie-updates"),
           ("debian-security", "trixie-security")]
SNAPSHOT = "20261117T000000Z"


def inspect():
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
        if expiry and parsedate_to_datetime(expiry) <= datetime.now(timezone.utc):
            raise ValueError("Snapshot metadata expired, review a new snapshot")
        results.append({"suite": suite, "url": url, "date": fields["Date"],
                        "valid_until": expiry, "sha256": hashlib.sha256(raw).hexdigest()})
    return results


if __name__ == "__main__":
    print(json.dumps(inspect(), indent=2))
