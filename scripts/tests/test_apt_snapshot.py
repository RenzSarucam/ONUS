from io import BytesIO
from pathlib import Path
import sys
from unittest.mock import patch
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_apt_snapshot as snapshot


def test_snapshot_dates_and_digests():
    def response(url, **kwargs):
        suite = url.split("/")[-2]
        return BytesIO(f"Codename: {suite}\nDate: Mon, 16 Nov 2026 21:22:54 UTC\nValid-Until: Mon, 23 Nov 2099 21:22:54 UTC\n".encode())
    with patch.object(snapshot, "urlopen", side_effect=response):
        rows = snapshot.inspect()
    assert len(rows) == 3 and all(len(row["sha256"]) == 64 for row in rows)


@pytest.mark.parametrize("raw", [b"Codename: foreign\n"])
def test_invalid_snapshot_rejected(raw):
    with patch.object(snapshot, "urlopen", return_value=BytesIO(raw)), pytest.raises(ValueError):
        snapshot.inspect()


def test_historical_snapshot_records_expiry_without_rejecting_reproducible_builds():
    def response(url, **kwargs):
        suite = url.split('/')[-2]
        return BytesIO(f'Codename: {suite}\nDate: Mon, 16 Nov 2020 21:22:54 UTC\nValid-Until: Mon, 23 Nov 2020 21:22:54 UTC\n'.encode())
    with patch.object(snapshot, 'urlopen', side_effect=response):
        rows = snapshot.inspect()
    assert len(rows) == 3
    assert all(row['expired'] is True for row in rows)
    assert all(row['valid_until'] == 'Mon, 23 Nov 2020 21:22:54 UTC' for row in rows)
    with patch.object(snapshot, 'urlopen', side_effect=response), pytest.raises(ValueError, match='expired'):
        snapshot.inspect(require_fresh=True)


def test_pinned_snapshot_sources_disable_only_expiry_check():
    sources = (Path(__file__).resolve().parents[2] / 'backend' / 'acceptance.sources').read_text()
    assert sources.count('Check-Valid-Until: no') == 2
    assert sources.count('Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg') == 2
    assert 'Trusted: yes' not in sources
