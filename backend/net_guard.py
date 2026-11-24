
"""SSRF protection for outbound ONUS scanning requests.

Default behavior:
    Reject private, loopback, link-local, reserved and other
    non-public IP addresses.

Local laboratory exception:
    ONUS_LOCAL_LAB_JUICESHOP=1 allows ONLY juiceshop.test
    when its address matches the Docker juice-shop service.

WARNING:
    The laboratory exception is not intended for public,
    shared, or production deployments.
"""

import os
from contextvars import ContextVar
from contextlib import contextmanager
from target_policy import can_start_scan
import ipaddress
import socket
from urllib.parse import urlsplit, urljoin

import requests
from requests.adapters import HTTPAdapter
from urllib3 import HTTPConnectionPool, HTTPSConnectionPool


# Additional networks that must never be scanned by default.
_EXTRA_BLOCKED = [
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("64:ff9b:1::/48"),
    ipaddress.ip_network("2002::/16"),
    ipaddress.ip_network("2001::/32"),
    ipaddress.ip_network("fec0::/10"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("198.18.0.0/15"),
]

_LAB_NETWORKS = tuple(map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
_REDIRECT_CODES = {301, 302, 303, 307, 308}
_MAX_REDIRECTS = 5
_request_origin = ContextVar("guarded_request_origin", default=None)


def _pin_sort_key(ip_str: str):
    """Sort IPv4 before IPv6."""
    ip = ipaddress.ip_address(ip_str.split("%")[0])
    return (ip.version, ip_str)


class SsrfBlocked(ValueError):
    """Raised when a destination fails SSRF security checks."""


def _ip_is_disallowed(ip_str: str) -> bool:
    """Determine whether an IP is blocked by the SSRF policy."""

    ip = ipaddress.ip_address(ip_str)

    # Unwrap IPv4-mapped IPv6 addresses.
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped

    return (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
        or any(ip in net for net in _EXTRA_BLOCKED)
    )


def _allow_exact_juice_shop_lab(
    host: str,
    ips: list[str],
) -> bool:
    """
    Allow exactly one local Docker training target.

    Requirements:
      - Explicit lab flag must equal "1".
      - Host must be exactly juiceshop.test.
      - Host must resolve to exactly one IPv4 address.
      - IP must match Docker's juice-shop service.
      - IP must be private but not loopback/link-local/etc.

    All other destinations remain subject to SSRF checks.
    """

    if os.environ.get("ONUS_LOCAL_LAB_JUICESHOP") != "1":
        return False

    if host != "juiceshop.test":
        return False

    if len(ips) != 1:
        return False

    try:
        service_ips = {
            entry[4][0]
            for entry in socket.getaddrinfo(
                "juice-shop",
                None,
            )
        }

        if len(service_ips) != 1:
            return False

        if set(ips) != service_ips:
            return False

        address = ipaddress.ip_address(ips[0])

        return (
            isinstance(address, ipaddress.IPv4Address)
            and any(address in net for net in _LAB_NETWORKS)
            and not address.is_loopback
            and not address.is_link_local
            and not address.is_reserved
            and not address.is_multicast
            and not address.is_unspecified
            and not any(
                address in net
                for net in _EXTRA_BLOCKED
            )
        )

    except (OSError, ValueError):
        return False


def resolve_public_ips(host: str) -> list[str]:
    """
    Resolve all IP addresses for a host.

    Normally, reject any destination with a non-public IP.

    A local laboratory exception is permitted only when
    _allow_exact_juice_shop_lab() explicitly approves it.
    """

    # Handle IP literals directly.
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None

    if ip is not None:
        if _ip_is_disallowed(str(ip)) and not _operator_addresses_allowed(host, [str(ip)]):
            raise SsrfBlocked(
                f"{host} is a non-public address"
            )

        return [str(ip)]

    # Resolve DNS.
    try:
        infos = socket.getaddrinfo(host, None)

    except socket.gaierror as e:
        raise SsrfBlocked(
            f"{host} does not resolve ({e})"
        )

    ips = sorted(
        {info[4][0] for info in infos},
        key=_pin_sort_key,
    )

    if not ips:
        raise SsrfBlocked(
            f"{host} does not resolve"
        )

    # Normal SSRF restriction.
    bad = [
        ip
        for ip in ips
        if _ip_is_disallowed(ip)
    ]

    if bad or host == "juiceshop.test":
        # Only the explicitly authorized Docker lab target
        # may pass the private-address check.
        if not _operator_addresses_allowed(host, ips) and not _allow_exact_juice_shop_lab(host, ips):
            raise SsrfBlocked(
                f"{host} resolves to non-public "
                f"address(es): {', '.join(bad)}"
            )

    return ips


def assert_public_host(host: str) -> None:
    """
    Dispatch-time security gate for scanning modules.

    External scanning tools may perform their own DNS
    resolution after this check.
    """
    resolve_public_ips(host)


_job_scope = ContextVar("scan_target_scope", default=None)


@contextmanager
def scan_transport_scope(host, mode, still_authorized, *, target=None):
    if target is not None and target.host != host:
        raise SsrfBlocked('Target scope mismatch')
    token = _job_scope.set((host, mode, still_authorized, target))
    try:
        yield
    finally:
        _job_scope.reset(token)


def require_transport_scope(host):
    scope = _job_scope.get()
    if scope is None or scope[0] != host or (scope[3] is None and not can_start_scan(host, scope[1])) or not scope[2]():
        raise SsrfBlocked("No matching target approval")
    return scope[1]


def _operator_addresses_allowed(host, addresses):
    scope = _job_scope.get()
    if scope is None or scope[0] != host or scope[3] is None:
        return False
    require_transport_scope(host)
    from target_policy import operator_address_allowed
    try:
        confirmed_ip = ipaddress.ip_address(scope[3].host)
    except ValueError:
        return False
    return bool(addresses) and all(ipaddress.ip_address(ip) == confirmed_ip and operator_address_allowed(ip) for ip in addresses)


def scoped_target_url(host):
    scope = _job_scope.get()
    if scope is not None and scope[3] is not None:
        require_transport_scope(host)
        return scope[3].url
    return f"{'http' if host == 'juiceshop.test' else 'https'}://{host}"


def checked_origin(url):
    parsed = urlsplit(url)
    host = parsed.hostname
    if not host or parsed.username is not None or parsed.password is not None:
        raise SsrfBlocked("Invalid destination authority")
    if parsed.scheme not in ("https", "http"):
        raise SsrfBlocked("Invalid destination protocol")
    scope = _job_scope.get()
    if scope is not None and scope[3] is not None:
        from scan_target import target_allows_url
        require_transport_scope(host)
        if not target_allows_url(scope[3], url, mode=scope[1]):
            raise SsrfBlocked('Destination outside confirmed URL scope')
        return parsed.scheme, host, parsed.port or (443 if parsed.scheme == 'https' else 80)
    if parsed.scheme == "http" and (host != "juiceshop.test" or os.getenv("ONUS_LOCAL_LAB_JUICESHOP") != "1"):
        raise SsrfBlocked("Plain HTTP restricted to the local lab")
    default_port = 443 if parsed.scheme == "https" else 80
    if parsed.port not in (None, default_port):
        raise SsrfBlocked("Destination port outside approved scope")
    return parsed.scheme, host, default_port


class _PinnedPoolAdapter(HTTPAdapter):
    """
    HTTP adapter that pins connections to validated IPs.

    The original hostname is preserved for HTTP Host
    and TLS SNI.

    Redirects to different hosts go through validation.
    """

    def __init__(self, *a, **k):
        self._pools = {}
        super().__init__(*a, **k)

    def send(self, request, **kwargs):
        origin = checked_origin(request.url)
        require_transport_scope(origin[1])
        if _request_origin.get() != origin:
            raise SsrfBlocked("Redirect outside original origin")
        kwargs["verify"] = True
        kwargs["proxies"] = {}
        host = origin[1]

        if host:
            host_header = f'[{host}]' if ':' in host else host
            default_port = 443 if origin[0] == 'https' else 80
            request.headers["Host"] = host_header if origin[2] == default_port else f'{host_header}:{origin[2]}'

        return super().send(request, **kwargs)

    def get_connection(self, url, proxies=None):
        parsed = urlsplit(url)

        host = parsed.hostname
        scheme = parsed.scheme

        if not host:
            raise SsrfBlocked(
                f"no host in URL: {url!r}"
            )

        port = parsed.port or (
            443 if scheme == "https" else 80
        )

        key = (scheme, host, port)

        pool = self._pools.get(key)

        if pool is None:
            # Validate destination and pin its first IP.
            ip = resolve_public_ips(host)[0]

            if scheme == "https":
                pool = HTTPSConnectionPool(
                    ip,
                    port=port,
                    server_hostname=host,
                    assert_hostname=host,
                    cert_reqs="CERT_REQUIRED",
                    retries=False,
                )

            else:
                pool = HTTPConnectionPool(
                    ip,
                    port=port,
                    retries=False,
                )

            self._pools[key] = pool

        return pool

    def get_connection_with_tls_context(
        self,
        request,
        verify,
        proxies=None,
        cert=None,
    ):
        return self.get_connection(
            request.url,
            proxies,
        )

    def close(self):
        for pool in self._pools.values():
            try:
                pool.close()
            except Exception:
                pass

        self._pools.clear()
        super().close()


def guarded_request(
    method: str,
    url: str,
    *,
    session: requests.Session | None = None,
    follow: bool | None = None,
    max_redirects: int = _MAX_REDIRECTS,
    **kwargs,
) -> requests.Response:
    """
    Make an HTTP request through the SSRF-guarded adapter.

    Only same-origin redirects are permitted. TLS verifies the original hostname.
    """

    if follow is None:
        follow = kwargs.get(
            "allow_redirects",
            True,
        )

    origin = checked_origin(url)
    require_transport_scope(origin[1])
    def limit_redirect(response, *args, **options):
        if response.is_redirect:
            response.close()
            if follow and checked_origin(urljoin(response.url, response.headers["Location"])) != origin:
                raise SsrfBlocked("Redirect outside original origin")

    kwargs["hooks"] = {"response": [limit_redirect]}
    kwargs["verify"] = True
    kwargs["allow_redirects"] = follow

    if session is not None or kwargs.get("auth") is not None or kwargs.get("cert") is not None:
        raise SsrfBlocked("Custom sessions and credentials are unavailable on guarded requests")
    sess = requests.Session()
    adapter = _PinnedPoolAdapter()
    sess.mount("https://", adapter)
    sess.mount("http://", adapter)
    sess.trust_env = False
    sess.max_redirects = min(max_redirects, _MAX_REDIRECTS)
    token = _request_origin.set(origin)

    try:
        return sess.request(
            method,
            url,
            **kwargs,
        )

    finally:
        _request_origin.reset(token)
        sess.close()


def guarded_get(
    url: str,
    **kwargs,
) -> requests.Response:
    """Perform an SSRF-guarded HTTP GET request."""

    return guarded_request(
        "get",
        url,
        **kwargs,
    )


def _demo() -> None:
    """Basic SSRF policy self-test."""

    bad = [
        "127.0.0.1",
        "10.0.0.5",
        "169.254.169.254",
        "192.168.1.1",
        "::1",
        "fe80::1",
        "100.64.0.1",
        "0.0.0.0",
        "::ffff:10.0.0.1",
        "224.0.0.1",
    ]

    good = [
        "8.8.8.8",
        "1.1.1.1",
        "93.184.216.34",
        "2606:2800:220:1:248:1893:25c8:1946",
    ]

    for ip in bad:
        assert _ip_is_disallowed(ip), (
            f"should block {ip}"
        )

    for ip in good:
        assert not _ip_is_disallowed(ip), (
            f"should allow {ip}"
        )

    for ip in bad:
        try:
            resolve_public_ips(ip)

        except SsrfBlocked:
            pass

        else:
            raise AssertionError(
                f"resolve should reject {ip}"
            )

    assert resolve_public_ips("8.8.8.8") == [
        "8.8.8.8"
    ]

    mixed = sorted(
        {
            "2606:2800:220:1::1",
            "93.184.216.34",
            "1.1.1.1",
        },
        key=_pin_sort_key,
    )

    assert mixed[0] == "1.1.1.1"

    print("net_guard self-check OK")


if __name__ == "__main__":
    _demo()


