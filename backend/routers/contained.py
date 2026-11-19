"""Capability-only internal admission endpoint for per-request proxy checks."""
from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, ConfigDict, StrictBool

from contained_leases import permit
from database import get_db


router = APIRouter(prefix="/api/internal", tags=["contained"])


class PermitRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    consume: StrictBool = False


@router.post("/scans/{scan_id}/tools/{module}/{request_id}/permit")
def tool_permit(scan_id: str, module: str, request_id: str, body: PermitRequest,
                token: str | None = Header(default=None, alias="X-ONUS-Lease"),
                db=Depends(get_db)):
    try:
        result = permit(db, scan_id, module, request_id, token, body.consume)
    except Exception:
        raise HTTPException(status_code=403, detail="Contained tool permission refused") from None
    if not result["allowed"]:
        raise HTTPException(status_code=403, detail="Contained tool permission refused")
    return result
