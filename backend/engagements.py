"""Durable operator-attested developer approval, bound to an original scan."""
from datetime import datetime, timezone
from types import SimpleNamespace
import re


def _utc(value):
    if not isinstance(value, datetime):
        raise PermissionError("Valid assessment approval required")
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def validate_approval(application, approval, scan, *, now=None):
    from tasks.base_task import module_ids_for_mode
    now = datetime.now(timezone.utc) if now is None else _utc(now)
    if (application is None or approval is None or not scan.user_id
            or approval.id != scan.approval_id
            or approval.application_id != application.id
            or application.owner_id != scan.user_id or approval.owner_id != scan.user_id
            or application.domain != scan.domain or scan.scan_type not in ("quick", "full")
            or approval.revoked_at is not None or approval.operator_attested is not True
            or not isinstance(approval.modules, list)
            or not set(module_ids_for_mode(scan.scan_type)).issubset(approval.modules)
            or not isinstance(approval.evidence_sha256, str)
            or re.fullmatch(r"[a-fA-F0-9]{64}", approval.evidence_sha256) is None
            or not _utc(approval.starts_at) <= now < _utc(approval.expires_at)):
        raise PermissionError("Valid assessment approval required")


def require_scan_approval(db, scan, *, lock=False):
    from models import Application, AssessmentApproval
    approval_id = getattr(scan, "approval_id", None)
    if approval_id is None:
        raise PermissionError("Original developer approval required")
    approval = db.get(AssessmentApproval, approval_id, populate_existing=True, with_for_update=lock)
    application = db.get(Application, approval.application_id, populate_existing=True) if approval else None
    validate_approval(application, approval, scan)


def approve_admission(db, user_id, domain, mode, approval_id, *, lock=False):
    scope = SimpleNamespace(user_id=user_id, domain=domain, scan_type=mode, approval_id=approval_id)
    require_scan_approval(db, scope, lock=lock)


def confirmation_digest(scan):
    """Bind every consent field; never accept a changed target under old consent."""
    import hashlib
    import hmac
    import json
    from config import settings
    fields = [str(scan.id), str(scan.user_id), scan.domain, scan.target_url, scan.scan_type,
        scan.authorized_modules, _utc(scan.authorization_confirmed_at).isoformat(),
        scan.authorization_policy]
    # Preserve existing bounded signatures. Original jobs additionally bind
    # credential intent; removing/changing either field invalidates consent.
    profile = getattr(scan, 'execution_profile', None) or 'bounded'
    if profile != 'bounded':
        fields.extend([profile, scan.credentialed])
    body = json.dumps(fields, separators=(',', ':'))
    return hmac.new(settings.SECRET_KEY.encode(), body.encode(), hashlib.sha256).hexdigest()


def require_scan_authorization(db, scan, *, lock=False):
    from config import settings
    policy = getattr(scan, 'authorization_policy', None)
    profile = getattr(scan, 'execution_profile', None) or 'bounded'
    if profile not in ('bounded', 'original') or (profile == 'original' and policy != 'operator_confirmation'):
        raise PermissionError('Original execution requires operator confirmation')
    if policy in (None, 'managed'):
        if settings.REQUIRE_AUTH or policy == 'managed':
            require_scan_approval(db, scan, lock=lock)
            if scan.scan_type == 'full':
                require_original_claim(db, scan)
        return
    if policy != 'operator_confirmation':
        raise PermissionError('Unknown scan authorization policy')
    import hmac
    from models import User
    from security import operator_allowed
    from scan_target import parse_scan_target
    from target_policy import validate_operator_host
    from tasks.base_task import module_ids_for_mode
    try:
        owner = db.get(User, scan.user_id, populate_existing=True) if scan.user_id else None
        target = parse_scan_target(scan.target_url)
        validate_operator_host(target.host)
        if (not owner or not owner.email_verified or not operator_allowed(owner.email)
                or scan.authorized is not True
                or (scan.credentialed is not False and not (profile == 'original' and scan.credentialed is True))
                or scan.approval_id is not None or scan.domain_verification_id is not None
                or target.host != scan.domain or target.url != scan.target_url
                or scan.scan_type not in ('quick', 'full')
                or scan.authorized_modules != module_ids_for_mode(scan.scan_type)
                or _utc(scan.authorization_confirmed_at) > datetime.now(timezone.utc)
                or not isinstance(scan.authorization_digest, str)
                or not hmac.compare_digest(scan.authorization_digest, confirmation_digest(scan))):
            raise PermissionError('Invalid original operator confirmation')
    except (ValueError, TypeError, AttributeError):
        raise PermissionError('Invalid original operator confirmation') from None


def require_original_claim(db, scan):
    """Revalidate the exact original claim, never substitute a later verification."""
    from models import DomainVerification
    from security import domain_covers
    claim_id = getattr(scan, "domain_verification_id", None)
    row = db.get(DomainVerification, claim_id, populate_existing=True) if claim_id else None
    if (row is None or row.status != "verified" or row.user_id != scan.user_id
            or not domain_covers(row.domain, scan.domain)
            or _utc(row.expires_at) <= datetime.now(timezone.utc)):
        raise PermissionError("Original domain verification expired or revoked")


def original_claim_for_admission(db, user_id, domain, claim_key=None, *, lock=False):
    from models import DomainVerification
    from security import domain_covers
    from routers.verify import _hash_key
    now = datetime.now(timezone.utc)
    query = db.query(DomainVerification).filter(
        DomainVerification.user_id == user_id,
        DomainVerification.status == "verified",
    ).populate_existing()
    rows = (query.with_for_update() if lock else query).all()
    for row in rows:
        if (row.user_id == user_id and domain_covers(row.domain, domain)
                and row.expires_at is not None and _utc(row.expires_at) > now
                and (claim_key is None or (row.domain == domain and row.key_hash == _hash_key(claim_key)))):
            return row.id
    raise PermissionError("Current original domain verification required")
