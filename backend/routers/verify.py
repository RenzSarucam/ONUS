"""
Domain-ownership verification (Domain Control Validation) - claim-key model.

Flow (only enforced when config.REQUIRE_DOMAIN_VERIFICATION is True):

  POST /api/verify/domain            -> issue a challenge token for `domain`
                                        (place it as a homepage <meta> tag or a
                                        file under /.well-known/).
  POST /api/verify/domain/{id}/check -> re-observe the domain; if the token is
                                        present, mint a secret claim key (only
                                        its SHA-256 hash is stored) and return it
                                        ONCE. The domain is then verified until
                                        expires_at.

A scan for the domain must then present that claim key (POST /api/scan's
`claim_key`), whose hash must match a non-expired verified row. This binds the
verification to whoever holds the key - closing the "A verifies, B rides it"
bypass a domain-only cache would have - without needing user accounts.

Verification is strictly passive, read-only re-observation (one HTTP GET),
non-destructive, and obeys the same private-IP guardrail as scanning (via
schemas.normalize_domain). Cross-host redirects are NOT followed, so an open
redirect on the target can never be used to fake ownership.
"""
import hashlib
import ipaddress
import logging
import secrets
import socket
from datetime import datetime, timedelta
from html.parser import HTMLParser
from uuid import UUID

import urllib3
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import and_
from sqlalchemy.orm import Session

from config import settings
from database import get_db
from models import DomainVerification
from schemas import DomainVerifyRequest, DomainVerifyIssueResponse, DomainVerifyCheckResponse
from security import domain_covers, get_current_user, enforce_rate_limit


logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api", tags=["verify"])

_META_NAME = "onus-verification"
_CHALLENGE_FILE = ".well-known/onus-challenge.txt"
_TRANSITION_NETWORKS = tuple(map(ipaddress.ip_network, (
    "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32", "fec0::/10", "::ffff:0:0/96",
)))
_FETCH_TIMEOUT = 8             # seconds connect/read per GET
_MAX_HTML_BYTES = 512 * 1024   # only the homepage <head> matters; cap the read
_MAX_FILE_BYTES = 1024         # the challenge file is tiny; cap it hard


def _hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def _meta_tag(token: str) -> str:
    return f'<meta name="{_META_NAME}" content="{token}">'


def _file_path(_token: str = "") -> str:
    # Fixed public path (not token-based); the token lives in the file contents.
    return f"/{_CHALLENGE_FILE}"


def _file_contents(token: str) -> str:
    return f"onus-verification={token}"


class _MetaFinder(HTMLParser):
    """Collects the `content` of every <meta name="onus-verification"> — a real
    HTML parse, not a substring/regex match, so attribute order/quoting/comments
    can't fool it."""
    def __init__(self, name: str):
        super().__init__()
        self._name = name.lower()
        self.contents: list[str] = []

    def handle_starttag(self, tag: str, attrs):
        if tag.lower() != "meta":
            return
        d = {(k or "").lower(): (v or "") for k, v in attrs}
        if d.get("name", "").lower() == self._name:
            self.contents.append(d.get("content", ""))


def _meta_content_matches(html: str, token: str) -> bool:
    p = _MetaFinder(_META_NAME)
    try:
        p.feed(html)
    except Exception:  # noqa: BLE001 - malformed HTML must not raise
        pass
    return any(c.strip() == token for c in p.contents)


def _validate_resolved_host(host: str) -> str:
    """Resolve `host` and reject if ANY resolved address is internal/reserved
    (SSRF guard). Returns a single validated IP to pin the connection to
    (DNS-rebinding safe: we connect to THIS address, not re-resolve). Raises
    ValueError on resolution failure or a disallowed address."""
    # An IP literal that slipped past normalize_domain: validate directly.
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        raise ValueError("could not resolve host")
    ips = {info[4][0] for info in infos}
    if not ips:
        raise ValueError("host did not resolve to any address")
    for ip in ips:
        a = ipaddress.ip_address(ip.split("%")[0])  # strip zone id
        if (any(a in network for network in _TRANSITION_NETWORKS)
                or not a.is_global or a.is_private or a.is_loopback or a.is_link_local or a.is_multicast
                or a.is_reserved or a.is_unspecified):
            # Covers loopback v4/v6, RFC1918, link-local incl. 169.254.169.254
            # (cloud metadata), multicast, reserved, 0.0.0.0/::.
            raise ValueError(f"host resolves to a disallowed address ({ip})")
    v4 = [ip for ip in ips if ipaddress.ip_address(ip.split('%')[0]).version == 4]
    return (v4 or sorted(ips))[0]


def _safe_get(scheme: str, host: str, path: str, max_bytes: int) -> tuple[int, str]:
    """SSRF-safe GET: resolves + validates the host, pins the connection to the
    validated IP (rebinding-safe), sends the real Host header, never follows
    redirects, and reads at most `max_bytes`. Returns (status, body_text).
    Raises ValueError if the host is disallowed."""
    if scheme != "https":
        raise ValueError("Ownership verification requires HTTPS")
    ip = _validate_resolved_host(host)
    timeout = urllib3.Timeout(connect=_FETCH_TIMEOUT, read=_FETCH_TIMEOUT, total=_FETCH_TIMEOUT + 4)
    headers = {"Host": host, "User-Agent": "ONUS-DomainVerify/1.0"}
    pool = urllib3.HTTPSConnectionPool(
        ip, port=443, cert_reqs="CERT_REQUIRED", assert_hostname=host,
        server_hostname=host, timeout=timeout, retries=False)
    try:
        r = pool.request("GET", path, headers=headers, redirect=False, preload_content=False)
        body = r.read(max_bytes)
        r.release_conn()
        return r.status, body.decode("utf-8", "ignore")
    finally:
        pool.close()


def verify_domain_control(domain: str, method: str, token: str) -> tuple[bool, str]:
    """Check the challenge on the pinned HTTPS origin without following redirects."""
    file_check = method == "http_file"
    path = f"/{_CHALLENGE_FILE}" if file_check else "/"
    limit = _MAX_FILE_BYTES if file_check else _MAX_HTML_BYTES
    try:
        status, body = _safe_get("https", domain, path, limit)
    except ValueError:
        return False, "Ownership verification refused the destination"
    except Exception as exc:
        return False, f"HTTPS verification failed: {type(exc).__name__}"
    if status != 200:
        return False, f"HTTPS returned {status}"
    valid = body.strip() == _file_contents(token) if file_check else _meta_content_matches(body, token)
    return (True, "Challenge verified") if valid else (False, "Challenge contents did not match")


def domain_has_valid_claim(db: Session, domain: str, claim_key: str | None) -> bool:
    """Gate used by routers/scan.py: does `claim_key` prove a live, unexpired
    ownership claim for `domain`? Compares the key's hash - the plaintext key is
    never stored."""
    if not claim_key:
        return False
    row = db.query(DomainVerification).filter(
        and_(
            DomainVerification.domain == domain,
            DomainVerification.status == "verified",
            DomainVerification.key_hash == _hash_key(claim_key),
            DomainVerification.expires_at > datetime.utcnow(),
        )
    ).first()
    return row is not None


def user_has_verified_domain(db: Session, user_id) -> bool:
    """Does this user hold at least one live verified-domain row? Drives the
    frontend's 'verify_domain' vs 'ready' routing."""
    return db.query(DomainVerification).filter(
        and_(
            DomainVerification.user_id == user_id,
            DomainVerification.status == "verified",
            DomainVerification.expires_at > datetime.utcnow(),
        )
    ).first() is not None


def user_owns_domain(db: Session, user_id, target: str) -> bool:
    """Scan-authorization gate for REQUIRE_AUTH mode: does this user own a live
    verified domain that covers `target` (exact host or an authorized
    subdomain)? Uses label-boundary matching (security.domain_covers)."""
    rows = db.query(DomainVerification).filter(
        and_(
            DomainVerification.user_id == user_id,
            DomainVerification.status == "verified",
            DomainVerification.expires_at > datetime.utcnow(),
        )
    ).all()
    return any(domain_covers(r.domain, target) for r in rows)


def _require_hosted_user(user):
    """When REQUIRE_AUTH is on, domain challenges are per-user: caller must be
    authenticated with a verified email. Returns the user's id (or None in the
    account-less claim-key mode). Raises 401/403 otherwise."""
    if not settings.REQUIRE_AUTH:
        return None
    if user is None:
        raise HTTPException(status_code=401, detail="Authentication required.")
    if not user.email_verified:
        raise HTTPException(status_code=403, detail="Email address not verified.")
    return user.id


@router.post("/verify/domain", response_model=DomainVerifyIssueResponse)
def issue_challenge(request: DomainVerifyRequest, db: Session = Depends(get_db),
                    user=Depends(get_current_user)):
    """Issue (or re-use) a pending challenge for the domain. Re-using the latest
    pending row keeps the token stable if the caller re-requests instructions.
    In REQUIRE_AUTH mode the row is bound to the authenticated user."""
    uid = _require_hosted_user(user)
    enforce_rate_limit(f"challenge:{uid or request.domain}",
                       settings.RATE_LIMIT_CHALLENGE, settings.RATE_LIMIT_CHALLENGE_WINDOW)
    existing = db.query(DomainVerification).filter(
        and_(
            DomainVerification.domain == request.domain,
            DomainVerification.method == request.method,
            DomainVerification.status == "pending",
            DomainVerification.created_at > datetime.utcnow() - timedelta(seconds=settings.DOMAIN_CHALLENGE_TTL_SECONDS),
            DomainVerification.user_id == uid,
        )
    ).order_by(DomainVerification.created_at.desc()).first()

    if existing:
        row = existing
    else:
        token = secrets.token_hex(24)   # the SECURE_TOKEN; backend-generated only
        row = DomainVerification(domain=request.domain, method=request.method,
                                 token=token, status="pending", user_id=uid)
        db.add(row)
        db.commit()
        db.refresh(row)

    return DomainVerifyIssueResponse(
        verification_id=row.id,
        domain=row.domain,
        method=row.method,
        token=row.token,
        meta_tag=_meta_tag(row.token),
        file_path=_file_path(),
        file_contents=_file_contents(row.token),
        instructions=(
            f'Add this exact tag inside your homepage <head>: {_meta_tag(row.token)}'
            if row.method == "meta_tag" else
            f'Serve a file at {_file_path()} whose entire contents are exactly: '
            f'{_file_contents(row.token)}'
        ) + '  Then POST to /api/verify/domain/{id}/check to complete verification.',
    )


@router.post("/verify/domain/{verification_id}/check", response_model=DomainVerifyCheckResponse)
def check_challenge(verification_id: UUID, db: Session = Depends(get_db),
                    user=Depends(get_current_user)):
    uid = _require_hosted_user(user)
    enforce_rate_limit(f"verify:{uid or verification_id}",
                       settings.RATE_LIMIT_VERIFY, settings.RATE_LIMIT_VERIFY_WINDOW)
    row = db.query(DomainVerification).filter(DomainVerification.id == verification_id).first()
    if row is None or (settings.REQUIRE_AUTH and row.user_id != uid):
        # In hosted mode, don't reveal challenges that aren't the caller's.
        raise HTTPException(status_code=404, detail="Verification challenge not found")
    from target_policy import can_start_scan
    if not can_start_scan(row.domain, "full"):
        raise HTTPException(status_code=403, detail="Target outside verification scope")

    if row.status == "verified" and row.expires_at and row.expires_at > datetime.utcnow():
        # Already verified and still valid - do NOT re-mint the key (it is shown
        # exactly once). Re-issue + re-verify if the key was lost.
        return DomainVerifyCheckResponse(
            verified=True, domain=row.domain, expires_at=row.expires_at,
            detail="Already verified; claim key was issued once and is not shown again.",
        )

    # Pending challenges expire; a stale token can't be verified. Re-issue to
    # get a fresh one.
    lifetime = timedelta(seconds=settings.DOMAIN_CHALLENGE_TTL_SECONDS)
    if row.status != "pending" or not row.created_at or row.created_at <= datetime.utcnow() - lifetime:
        return DomainVerifyCheckResponse(
            verified=False, domain=row.domain,
            renewal_required=True, detail="Challenge expired. Request a new challenge and try again.",
        )

    ok, reason = verify_domain_control(row.domain, row.method, row.token)
    if not ok:
        return DomainVerifyCheckResponse(verified=False, domain=row.domain, detail=reason)

    claim_key = f"onus-key-{secrets.token_urlsafe(32)}"
    now = datetime.utcnow()
    expires_at = now + timedelta(days=settings.DOMAIN_VERIFICATION_TTL_DAYS)
    domain = row.domain
    if not can_start_scan(domain, "full"):
        raise HTTPException(status_code=403, detail="Target outside verification scope")
    updated = db.query(DomainVerification).filter(
        DomainVerification.id == row.id,
        DomainVerification.user_id == uid,
        DomainVerification.status == "pending",
        DomainVerification.token == row.token,
        DomainVerification.domain == domain,
        DomainVerification.method == row.method,
        DomainVerification.created_at > now - lifetime,
    ).update({
        DomainVerification.status: "verified",
        DomainVerification.key_hash: _hash_key(claim_key),
        DomainVerification.verified_at: now,
        DomainVerification.expires_at: expires_at,
    }, synchronize_session=False)
    if updated != 1:
        db.rollback()
        raise HTTPException(status_code=409, detail="Challenge changed or expired. Check its current status.")
    db.commit()
    logger.info("Domain challenge verified")

    return DomainVerifyCheckResponse(
        verified=True, domain=domain, claim_key=claim_key, expires_at=expires_at,
        detail="Verified. Save this claim key - it is shown only once and is required to start scans.",
    )
