"""Store and read imported evidence independently from live scan results."""
import asyncio
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy.orm import Session

from analysis.offline_capture import MAX_BYTES
from config import settings
from database import get_db
from models import EvidenceSupplement
from reports.evidence import prepare_attachment, render_attachment, require_import_permission
from routers.scan import get_owned_scan_or_404

router = APIRouter(prefix="/api/scan", tags=["report"])


def owned_scan(scan_id, request, db, *, lock=False):
    if not settings.REQUIRE_AUTH:
        raise HTTPException(403, "Authenticated owner required")
    scan = get_owned_scan_or_404(scan_id, request, db, lock=lock)
    if scan.authorized is not True:
        raise HTTPException(403, "Authorized scan required")
    return scan


async def bounded_capture(request: Request):
    if request.headers.get("content-type", "").split(";")[0].lower() != "application/json":
        raise HTTPException(415, "Expected application/json")
    raw = bytearray()
    try:
        async with asyncio.timeout(5):
            async for chunk in request.stream():
                if len(chunk) > MAX_BYTES - len(raw):
                    raise HTTPException(413, "Capture exceeds input limit")
                raw.extend(chunk)
    except TimeoutError:
        raise HTTPException(408, "Capture upload timed out")
    return bytes(raw)


@router.put("/{scan_id}/evidence")
def import_evidence(scan_id: UUID, request: Request, raw: bytes = Depends(bounded_capture),
                    db: Session = Depends(get_db)):
    scan = owned_scan(scan_id, request, db, lock=True)
    try:
        manifest = prepare_attachment(raw, scan.id, scan.domain)
        existing = db.get(EvidenceSupplement, scan.id)
        if existing and manifest["sha256"] != existing.manifest["sha256"]:
            raise HTTPException(409, "A different supplement already exists")
        if existing:
            return existing.manifest
        pdf_data = render_attachment(manifest)
        require_import_permission(scan.domain)
    except PermissionError:
        raise HTTPException(403, "Target approval required")
    except (ValueError, RecursionError, OverflowError):
        raise HTTPException(422, "Invalid evidence capture")
    db.add(EvidenceSupplement(scan_id=scan.id, manifest=manifest, pdf_data=pdf_data))
    db.commit()
    return manifest


@router.get("/{scan_id}/evidence")
def read_evidence(scan_id: UUID, request: Request, pdf: bool = False, db: Session = Depends(get_db)):
    scan = owned_scan(scan_id, request, db)
    stored = db.get(EvidenceSupplement, scan.id)
    if stored is None:
        raise HTTPException(404, "Evidence supplement unavailable")
    if pdf:
        return Response(stored.pdf_data, media_type="application/pdf",
                        headers={"Content-Disposition": f'attachment; filename="imported-{scan_id}.pdf"'})
    return stored.manifest
