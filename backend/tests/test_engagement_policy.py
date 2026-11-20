"""Original approval binding must survive queueing, but never revocation."""
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from uuid import uuid4

import pytest


def records():
    owner, application_id, approval_id = uuid4(), uuid4(), uuid4()
    now = datetime.now(timezone.utc)
    application = SimpleNamespace(id=application_id, owner_id=owner, domain="fixture.example")
    approval = SimpleNamespace(id=approval_id, application_id=application_id, owner_id=owner,
        starts_at=now-timedelta(minutes=1), expires_at=now+timedelta(hours=1), revoked_at=None,
        modules=["headers", "ssl_tls", "tech_fingerprint"], evidence_sha256="a"*64,
        operator_attested=True)
    scan = SimpleNamespace(user_id=owner, domain="fixture.example", scan_type="quick", approval_id=approval_id)
    return application, approval, scan


def test_current_original_approval_allows_selected_modules():
    from engagements import validate_approval
    application, approval, scan = records()
    validate_approval(application, approval, scan)


@pytest.mark.parametrize("change", ["revoked", "expired", "future", "owner", "domain", "module", "binding", "unattested"])
def test_scope_changes_refuse_original_job(change):
    from engagements import validate_approval
    application, approval, scan = records()
    if change == "revoked": approval.revoked_at = datetime.now(timezone.utc)
    elif change == "expired": approval.expires_at = datetime.now(timezone.utc)-timedelta(seconds=1)
    elif change == "future": approval.starts_at = datetime.now(timezone.utc)+timedelta(hours=1)
    elif change == "owner": application.owner_id = uuid4()
    elif change == "domain": application.domain = "other.example"
    elif change == "module": approval.modules = ["headers"]
    elif change == "binding": scan.approval_id = uuid4()
    elif change == "unattested": approval.operator_attested = False
    with pytest.raises(PermissionError):
        validate_approval(application, approval, scan)


def test_reapproval_does_not_authorize_an_old_job():
    from engagements import validate_approval
    application, approval, scan = records()
    approval.id = uuid4()
    with pytest.raises(PermissionError):
        validate_approval(application, approval, scan)
