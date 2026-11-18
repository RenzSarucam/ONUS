import ipaddress
import json
from pathlib import Path
from datetime import datetime, timezone

TARGET_FILE = Path("/app/backend/approved_targets.json")


def get_target(host, *, registry=None):
    if not isinstance(host, str) or not host.strip().rstrip("."):
        return None
    host = host.strip().lower().rstrip(".")
    try:
        data = json.loads((TARGET_FILE if registry is None else registry).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError, TypeError):
        return None

    if not isinstance(data, dict):
        return None

    targets = data.get("targets")
    if not isinstance(targets, list):
        return None

    match = None
    for entry in targets:
        if not isinstance(entry, dict):
            continue
        name = entry.get("host")
        if isinstance(name, str) and name.strip().lower().rstrip(".") == host:
            if match is not None:
                return None
            match = entry
    if match is None or match.get("revoked", False) is not False:
        return None
    if "expires_at" in match:
        try:
            expiry = datetime.fromisoformat(match["expires_at"])
            if expiry.tzinfo is None or expiry <= datetime.now(timezone.utc):
                return None
        except (TypeError, ValueError):
            return None
    return match


def is_approved_private_ip(host):
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False

    if not isinstance(ip, ipaddress.IPv4Address):
        return False

    if not ip.is_private:
        return False

    if (
        ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    ):
        return False

    return get_target(host) is not None


def can_start_scan(host, mode, authenticated=False, *, registry=None):
    entry = get_target(host, registry=registry)

    if entry is None:
        return False

    modes = entry.get("modes", [])
    if not isinstance(modes, list):
        return False

    if mode not in ("quick", "full") or mode not in modes:
        return False

    if authenticated and entry.get("allow_authenticated") is not True:
        return False

    return True