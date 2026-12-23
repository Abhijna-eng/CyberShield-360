"""Private Incident Evidence Locker routes (strictly user-scoped)."""
from __future__ import annotations

import hashlib
import uuid
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from ..config import settings
from ..database import get_db
from ..models import IncidentReport, User
from ..schemas import IncidentResponse
from ..security import get_current_user

router = APIRouter(prefix="/api/incidents", tags=["Incident Evidence Locker"])

ALLOWED_EVIDENCE_EXTS = {
    ".png", ".jpg", ".jpeg", ".webp", ".pdf", ".txt", ".csv", ".json", ".eml",
}


def _to_response(item: IncidentReport) -> IncidentResponse:
    return IncidentResponse(
        id=item.id,
        title=item.title,
        incident_type=item.incident_type,
        severity=item.severity,
        description=item.description,
        suspicious_url=item.suspicious_url,
        suspicious_message=item.suspicious_message,
        evidence_original_name=item.evidence_original_name,
        evidence_sha256=item.evidence_sha256,
        evidence_mime=item.evidence_mime,
        has_attachment=bool(item.evidence_stored_name),
        created_at=item.created_at,
    )


@router.get("", response_model=list[IncidentResponse])
def list_incidents(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    items = (
        db.query(IncidentReport)
        .filter(IncidentReport.user_id == current_user.id)
        .order_by(IncidentReport.created_at.desc())
        .all()
    )
    return [_to_response(i) for i in items]


@router.post("", response_model=IncidentResponse, status_code=status.HTTP_201_CREATED)
async def create_incident(
    title: str = Form(..., min_length=3, max_length=200),
    incident_type: str = Form(default="other", max_length=64),
    severity: str = Form(default="Medium"),
    description: str = Form(..., min_length=5, max_length=10000),
    suspicious_url: Optional[str] = Form(default=None),
    suspicious_message: Optional[str] = Form(default=None),
    file: Optional[UploadFile] = File(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    norm_severity = severity.capitalize()
    if norm_severity not in ("Low", "Medium", "High"):
        norm_severity = "Medium"

    orig_name = None
    stored_name = None
    sha256_hex = None
    mime_type = None

    if file and file.filename:
        orig_name = Path(file.filename).name[:200]
        ext = Path(orig_name).suffix.lower()
        if ext not in ALLOWED_EVIDENCE_EXTS:
            raise HTTPException(
                status_code=400,
                detail=f"Evidence file type '{ext}' is not allowed. Allowed: {', '.join(sorted(ALLOWED_EVIDENCE_EXTS))}.",
            )
        data = await file.read()
        if len(data) > settings.MAX_EVIDENCE_SIZE_BYTES:
            raise HTTPException(
                status_code=413,
                detail=f"Evidence attachment exceeds {settings.MAX_EVIDENCE_SIZE_BYTES // (1024 * 1024)} MB.",
            )
        if data:
            stored_name = f"{uuid.uuid4().hex}{ext}"
            target = settings.UPLOAD_DIR / "evidence" / stored_name
            target.write_bytes(data)
            sha256_hex = hashlib.sha256(data).hexdigest()
            mime_type = (file.content_type or "application/octet-stream")[:100]

    record = IncidentReport(
        user_id=current_user.id,
        title=title.strip(),
        incident_type=incident_type.strip(),
        severity=norm_severity,
        description=description.strip(),
        suspicious_url=(suspicious_url or "").strip() or None,
        suspicious_message=(suspicious_message or "").strip() or None,
        evidence_original_name=orig_name,
        evidence_stored_name=stored_name,
        evidence_sha256=sha256_hex,
        evidence_mime=mime_type,
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return _to_response(record)


@router.get("/{incident_id}/evidence")
def download_evidence(
    incident_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    item = (
        db.query(IncidentReport)
        .filter(IncidentReport.id == incident_id, IncidentReport.user_id == current_user.id)
        .first()
    )
    if not item:
        raise HTTPException(status_code=404, detail="Incident record not found.")
    if not item.evidence_stored_name:
        raise HTTPException(status_code=404, detail="No attachment found for this incident.")

    file_path = (settings.UPLOAD_DIR / "evidence" / Path(item.evidence_stored_name).name).resolve()
    evidence_root = (settings.UPLOAD_DIR / "evidence").resolve()
    if evidence_root not in file_path.parents or not file_path.exists():
        raise HTTPException(status_code=404, detail="Evidence file missing on server.")

    return FileResponse(
        path=str(file_path),
        filename=item.evidence_original_name or "evidence",
        media_type=item.evidence_mime or "application/octet-stream",
    )


@router.delete("/{incident_id}")
def delete_incident(
    incident_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    item = (
        db.query(IncidentReport)
        .filter(IncidentReport.id == incident_id, IncidentReport.user_id == current_user.id)
        .first()
    )
    if not item:
        raise HTTPException(status_code=404, detail="Incident record not found.")

    if item.evidence_stored_name:
        file_path = (settings.UPLOAD_DIR / "evidence" / Path(item.evidence_stored_name).name).resolve()
        evidence_root = (settings.UPLOAD_DIR / "evidence").resolve()
        if evidence_root in file_path.parents:
            file_path.unlink(missing_ok=True)

    db.delete(item)
    db.commit()
    return {"message": "Incident record deleted.", "id": incident_id}
