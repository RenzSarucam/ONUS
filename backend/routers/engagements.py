"""Owner-scoped application and external authorization attestations.

These records document approval supplied by an operator. They do not claim to
cryptographically prove a developer signature. The retained evidence digest
must correspond to the operator's independently retained signed authorization.
"""
from datetime import datetime, timezone
from uuid import UUID
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, StrictBool, field_validator
from database import get_db
from models import Application, AssessmentApproval
from routers.scan import _require_user
from schemas import normalize_domain
from security import enforce_rate_limit
from tasks.base_task import SCAN_MODULE_IDS

router = APIRouter(prefix="/api", tags=["applications"])


class ApplicationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    name: str = Field(min_length=1, max_length=160)
    domain: str
    developer_contact: str = Field(min_length=3, max_length=255)

    @field_validator("domain")
    @classmethod
    def domain_value(cls, value):
        return normalize_domain(value)


class ApprovalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    approved_by: str = Field(min_length=1, max_length=160)
    evidence_reference: str = Field(min_length=1, max_length=512)
    evidence_sha256: str = Field(pattern=r"^[a-fA-F0-9]{64}$")
    operator_attested: StrictBool
    modules: list[str] = Field(min_length=1, max_length=8)
    starts_at: datetime
    expires_at: datetime

    @field_validator("operator_attested")
    @classmethod
    def attested(cls, value):
        if value is not True:
            raise ValueError("Explicit developer authorization attestation required")
        return value

    @field_validator("modules")
    @classmethod
    def allowed_modules(cls, value):
        if len(set(value)) != len(value) or not set(value).issubset(SCAN_MODULE_IDS):
            raise ValueError("Select distinct registered assessment modules")
        return value

    @field_validator("starts_at", "expires_at")
    @classmethod
    def aware_time(cls, value):
        if value.tzinfo is None:
            raise ValueError("Approval times require a timezone")
        return value.astimezone(timezone.utc)


def _owner(request, db):
    user = _require_user(request, db)
    if user is None:
        raise HTTPException(403, "Authenticated owner required")
    return user


def _application(db, app_id, owner_id):
    row = db.get(Application, app_id)
    if row is None or row.owner_id != owner_id:
        raise HTTPException(404, "Application not found")
    return row


def _approval_json(row):
    return {"id": row.id, "application_id": row.application_id, "approved_by": row.approved_by,
        "evidence_reference": row.evidence_reference, "evidence_sha256": row.evidence_sha256,
        "modules": row.modules, "starts_at": row.starts_at, "expires_at": row.expires_at,
        "revoked_at": row.revoked_at, "operator_attested": row.operator_attested}


@router.get("/applications")
def applications(request: Request, db=Depends(get_db)):
    user = _owner(request, db)
    rows = db.query(Application).filter(Application.owner_id == user.id).order_by(Application.created_at.desc()).limit(200).all()
    result = []
    for row in rows:
        approvals = db.query(AssessmentApproval).filter(
            AssessmentApproval.application_id == row.id, AssessmentApproval.owner_id == user.id,
        ).order_by(AssessmentApproval.created_at.desc()).limit(100).all()
        result.append({"id": row.id, "name": row.name, "domain": row.domain,
            "developer_contact": row.developer_contact, "approvals": [_approval_json(a) for a in approvals]})
    return {"applications": result}


@router.post("/applications", status_code=201)
def register_application(body: ApplicationRequest, request: Request, db=Depends(get_db)):
    user = _owner(request, db)
    enforce_rate_limit(f"application:{user.id}", 30, 3600)
    from target_policy import get_target
    if get_target(body.domain) is None:
        raise HTTPException(403, "Target registry approval required")
    row = Application(owner_id=user.id, **body.model_dump())
    db.add(row)
    db.commit()
    db.refresh(row)
    return {"id": row.id, "name": row.name, "domain": row.domain}


@router.post("/applications/{app_id}/approvals", status_code=201)
def record_approval(app_id: UUID, body: ApprovalRequest, request: Request, db=Depends(get_db)):
    user = _owner(request, db)
    _application(db, app_id, user.id)
    enforce_rate_limit(f"approval:{user.id}", 30, 3600)
    if body.expires_at <= datetime.now(timezone.utc) or body.expires_at <= body.starts_at:
        raise HTTPException(422, "Approval must have a valid unexpired assessment window")
    row = AssessmentApproval(application_id=app_id, owner_id=user.id,
        **{**body.model_dump(), "evidence_sha256": body.evidence_sha256.lower()})
    db.add(row)
    db.commit()
    db.refresh(row)
    return _approval_json(row)


@router.post("/approvals/{approval_id}/revoke")
def revoke_approval(approval_id: UUID, request: Request, db=Depends(get_db)):
    user = _owner(request, db)
    row = db.query(AssessmentApproval).filter(AssessmentApproval.id == approval_id).populate_existing().with_for_update().first()
    if row is None or row.owner_id != user.id:
        raise HTTPException(404, "Approval not found")
    if row.revoked_at is None:
        row.revoked_at = datetime.now(timezone.utc)
        db.commit()
    return {"id": row.id, "revoked": True}
