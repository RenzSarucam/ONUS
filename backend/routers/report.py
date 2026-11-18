from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session
from uuid import UUID

from database import get_db
from models import Report, ScanStatus
from reports.generator import safe_filename
from routers.scan import get_owned_scan_or_404

router = APIRouter(prefix="/api", tags=["report"])


@router.get("/scan/{scan_id}/report")
def download_report(scan_id: UUID, http_request: Request, db: Session = Depends(get_db)):
    # Ownership enforced identically to the other scan-scoped endpoints: in
    # hosted mode a report for a scan the caller doesn't own returns 404.
    scan = get_owned_scan_or_404(scan_id, http_request, db)

    report = db.query(Report).filter(Report.scan_id == scan_id).order_by(Report.generated_at.desc()).first()

    if report is None:
        if scan.status in (ScanStatus.failed, ScanStatus.cancelled, ScanStatus.complete):
            raise HTTPException(
                status_code=404,
                detail="No PDF was saved for this scan.",
            )
        # Scan still running / queued / failed
        raise HTTPException(
            status_code=202,
            detail={"status": "pending", "message": "Scan not yet complete"},
        )

    date = (scan.completed_at or scan.started_at)
    filename = safe_filename(scan.domain, date)

    return StreamingResponse(
        iter([report.pdf_data]),
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
