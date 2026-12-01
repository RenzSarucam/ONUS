"""Lossless scan target identity, independent of permission to connect."""
from dataclasses import dataclass
import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit, unquote


@dataclass(frozen=True)
class ScanTarget:
    url: str
    host: str
    scheme: str
    port: int
    path: str


def parse_scan_target(value: str) -> ScanTarget:
    if not isinstance(value, str) or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError('Invalid target characters')
    value = value.strip()
    if not value or len(value) > 4096 or '\\' in value or '#' in value:
        raise ValueError('Invalid target URL')
    parsed = urlsplit(value if '://' in value else 'https://' + value)
    if parsed.scheme not in ('http', 'https') or not parsed.hostname or parsed.username is not None or parsed.password is not None:
        raise ValueError('HTTP(S) target without credentials required')
    host = parsed.hostname.lower().rstrip('.')
    if '%' in host or any(c.isspace() for c in host):
        raise ValueError('Invalid target host')
    try:
        host = str(ipaddress.ip_address(host))
    except ValueError:
        host = host.encode('idna').decode('ascii')
        if len(host) > 253 or not re.fullmatch(r'[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?', host) or any(
                not label or len(label) > 63 or label.startswith('-') or label.endswith('-') for label in host.split('.')):
            raise ValueError('Invalid target host')
    port = parsed.port if parsed.port is not None else (443 if parsed.scheme == 'https' else 80)
    if port < 1 or parsed.netloc.endswith(':'):
        raise ValueError('Invalid target port')
    path = parsed.path or '/'
    decoded = path
    for _ in range(8):
        if re.search(r'%(?![0-9a-fA-F]{2})', decoded) or re.search(r'%2f|%5c', decoded, re.I):
            raise ValueError('Ambiguous target path')
        if any(segment in ('.', '..') for segment in decoded.split('/')) or '\\' in decoded or '//' in decoded or any(ord(c) < 32 for c in decoded):
            raise ValueError('Ambiguous target path')
        next_path = unquote(decoded, errors='strict')
        if next_path == decoded:
            break
        decoded = next_path
    else:
        raise ValueError('Excessively encoded target path')
    authority = f'[{host}]' if ':' in host else host
    if parsed.port is not None:
        authority += ':' + str(parsed.port)
    url = urlunsplit((parsed.scheme, authority, path, parsed.query, ''))
    # Persist the same wire encoding that the guarded Requests transport uses.
    from requests import PreparedRequest
    prepared = PreparedRequest()
    prepared.prepare_url(url, None)
    url = prepared.url
    return ScanTarget(url, host, parsed.scheme, port, urlsplit(url).path)


def target_allows_url(target: ScanTarget, candidate: str, *, mode: str = 'quick') -> bool:
    try:
        other = parse_scan_target(candidate)
        return ((target.scheme, target.host, target.port) == (other.scheme, other.host, other.port)
                and (mode == 'full' or ((other.path == target.path or other.path.startswith(target.path.rstrip('/') + '/'))
                and urlsplit(target.url).query == urlsplit(other.url).query)))
    except (ValueError, UnicodeError):
        return False


def confirmed_probe_url(target: ScanTarget, relative_path: str) -> str:
    """Map the collector's homepage to the signed page without following redirects."""
    relative = urlsplit(relative_path)
    if (not relative_path.startswith('/') or relative_path.startswith('//')
            or relative.scheme or relative.netloc or relative.fragment or '\\' in relative_path
            or any(ord(char) < 32 for char in relative_path)):
        raise ValueError('Invalid relative probe path')
    if relative_path == '/':
        return target.url
    original = urlsplit(target.url)
    if relative.path == '/' and relative.query:
        query = '&'.join(value for value in (original.query, relative.query) if value)
        return urlunsplit((original.scheme, original.netloc, original.path, query, ''))
    return urlunsplit((original.scheme, original.netloc, relative.path, relative.query, ''))
