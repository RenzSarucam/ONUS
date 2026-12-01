"""Session-capable original-profile transport retaining the shared SSRF gate."""
from urllib.parse import urlsplit, urljoin
import requests
import os
import logging

MAX_RESPONSE_BYTES = 4 * 1024 * 1024
logger = logging.getLogger(__name__)
from requests.adapters import HTTPAdapter
import net_guard as _guard
from net_guard import SsrfBlocked, resolve_public_ips, require_transport_scope, scoped_target_url
from restored_scanners.compat import resolve_target_url


def checked_origin(url):
    parsed = urlsplit(url)
    if (not parsed.hostname or parsed.username is not None or parsed.password is not None
            or parsed.scheme not in ('http', 'https') or '\\' in parsed.netloc):
        raise SsrfBlocked('Invalid destination authority')
    mode = require_transport_scope(parsed.hostname)
    if mode != 'full':
        return _guard.checked_origin(url)
    approved = _guard.checked_origin(scoped_target_url(parsed.hostname))
    candidate = (parsed.scheme, parsed.hostname, parsed.port or (443 if parsed.scheme == 'https' else 80))
    if candidate != approved:
        raise SsrfBlocked('Destination outside confirmed origin')
    # Original full tests deliberately use encoded traversal payload paths.
    # Origin validation remains the shared gate; payload paths are not target
    # identities and must not be parsed as a fresh confirmation request.
    return approved


class _OriginalPinnedAdapter(_guard._PinnedPoolAdapter):
    def send(self, request, **kwargs):
        origin = checked_origin(request.url)
        require_transport_scope(origin[1])
        if _guard._request_origin.get() != origin:
            raise SsrfBlocked('Redirect outside original origin')
        # Explicit scanner profile permits inspection of invalid certificates,
        # while all destinations still use validated numeric pools and SNI.
        kwargs['proxies'] = {}
        host = '[' + origin[1] + ']' if ':' in origin[1] else origin[1]
        request.headers['Host'] = host if origin[2] == (443 if origin[0] == 'https' else 80) else f'{host}:{origin[2]}'
        return HTTPAdapter.send(self, request, **kwargs)


class Session(requests.Session):
    def __init__(self):
        super().__init__()
        self.trust_env = False
        self.verify = os.environ.get('REQUESTS_CA_BUNDLE') or os.environ.get('SSL_CERT_FILE') or True
        self.max_redirects = 5
        adapter = _OriginalPinnedAdapter()
        self.mount('http://', adapter)
        self.mount('https://', adapter)

    def request(self, method, url, **kwargs):
        origin = checked_origin(url)
        require_transport_scope(origin[1])
        self.trust_env = False
        kwargs['proxies'] = {}
        follow = kwargs.get('allow_redirects', True)
        def check_redirect(response, *args, **options):
            if follow and response.is_redirect:
                redirected = urljoin(response.url, response.headers['Location'])
                if checked_origin(redirected) != origin:
                    raise SsrfBlocked('Redirect outside original origin')
        def bound_response(response, *args, **options):
            try:
                if response._content is not False and response._content is not None:
                    content = response._content
                    if len(content) > MAX_RESPONSE_BYTES:
                        raise requests.RequestException('Original HTTP response exceeded the 4 MiB body limit')
                else:
                    chunks = []
                    size = 0
                    for chunk in response.iter_content(chunk_size=65536):
                        size += len(chunk)
                        if size > MAX_RESPONSE_BYTES:
                            raise requests.RequestException('Original HTTP response exceeded the 4 MiB body limit')
                        chunks.append(chunk)
                    content = b''.join(chunks)
                response._content = content
                response._content_consumed = True
                return response
            except requests.RequestException:
                logger.error('Original HTTP response exceeded the bounded body allowance or failed while reading')
                try:
                    response.close()
                except Exception:
                    pass
                raise
        # Bound every redirect body in its response hook, before Requests'
        # redirect resolver can read response.content without a size limit.
        kwargs['stream'] = True
        hooks = dict(kwargs.pop('hooks', {}) or {})
        hooks['response'] = [check_redirect, bound_response] + list(hooks.get('response') or [])
        kwargs['hooks'] = hooks
        token = _guard._request_origin.set(origin)
        try:
            return super().request(method, url, **kwargs)
        finally:
            _guard._request_origin.reset(token)


def guarded_request(method, url, *, session=None, follow=None, **kwargs):
    if follow is not None:
        kwargs['allow_redirects'] = follow
    if session is not None:
        if not isinstance(session, Session):
            raise SsrfBlocked('Original scans require a guarded Session')
        return session.request(method, url, **kwargs)
    with Session() as client:
        return client.request(method, url, **kwargs)


def guarded_get(url, **kwargs):
    return guarded_request('GET', url, **kwargs)


def fulfill_browser_route(route, *, session=None):
    """Chromium has no direct target egress: replays use the pinned client."""
    request = route.request
    if request.method not in ('GET', 'HEAD'):
        route.abort()
        return
    try:
        response = guarded_request(request.method, request.url,
            session=session, headers=request.all_headers(), allow_redirects=False, timeout=15, verify=False)
        headers = {k: v for k, v in response.headers.items()
                   if k.lower() not in ('content-encoding', 'content-length', 'transfer-encoding')}
        route.fulfill(status=response.status_code, headers=headers, body=response.content)
    except Exception:
        route.abort()
